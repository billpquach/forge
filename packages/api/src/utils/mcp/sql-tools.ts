import type { TRPC_ERROR_CODE_KEY } from "@trpc/server";
import { TRPCError } from "@trpc/server";
import { z } from "zod";

import type { Session } from "@forge/auth/server";
import type { ReadonlyQueryResult } from "@forge/db/readonly-client";
import { MCP_WITHHELD_COLUMNS } from "@forge/db/mcp-readonly";
import {
  queryReadonly,
  ReadonlyDatabaseMisconfiguredError,
  ReadonlyDatabaseNotConfiguredError,
  runReadonlySql,
} from "@forge/db/readonly-client";

import { loadPermissionsForUser } from "../permissions-db";
import { recordMcpActivity } from "./activity";

/**
 * The officer database tools: `forge_list_tables`, `forge_describe_table` and
 * `forge_query_database`. `IS_OFFICER` is the boundary, checked against
 * current permissions on every call. What an officer can read is decided by
 * the `forge_mcp_readonly` role, not here: these functions add no allowlist.
 *
 * Every call, allowed or not, writes one MCP activity record before it
 * returns. A call that cannot be recorded returns no data.
 */

/** Trusted, credential-free context from the MCP transport (#641). */
export interface McpSqlToolContext {
  clientId?: string | null;
  clientName?: string | null;
}

export const describeTableInputSchema = z
  .object({ table: z.string().trim().min(1).max(63) })
  .strict();

export const queryDatabaseInputSchema = z
  .object({ sql: z.string().trim().min(1).max(65_536) })
  .strict();

export type McpTableAccess = "full" | "none" | "partial";

export interface McpTableSummary {
  access: McpTableAccess;
  estimatedRows: number | null;
  name: string;
}

export interface McpColumnDescription {
  default: string | null;
  /** Why the column cannot be read; absent when it can. */
  hidden?: "not_granted" | "withheld";
  name: string;
  nullable: boolean;
  type: string;
}

export interface McpConstraintDescription {
  definition: string;
  kind: "check" | "exclusion" | "foreign_key" | "primary_key" | "unique";
  name: string;
}

export interface McpTableDescription {
  columns: McpColumnDescription[];
  constraints: McpConstraintDescription[];
  name: string;
  /** Foreign keys on other tables that point at this one. */
  referencedBy: { definition: string; name: string; table: string }[];
}

type ToolName =
  | "forge_describe_table"
  | "forge_list_tables"
  | "forge_query_database";

const deniedCodes: readonly TRPC_ERROR_CODE_KEY[] = [
  "FORBIDDEN",
  "UNAUTHORIZED",
];

/** Maps a failure to a client-safe error. Errors about the officer's own
 * query (classes 42 and 25, and 0A000) keep Postgres's message; anything else
 * gets a generic one, since it may describe infrastructure. */
function toToolError(cause: unknown): TRPCError {
  if (cause instanceof TRPCError) return cause;
  if (cause instanceof ReadonlyDatabaseNotConfiguredError)
    return new TRPCError({
      code: "PRECONDITION_FAILED",
      message: "The officer database tools are not configured.",
    });
  if (cause instanceof ReadonlyDatabaseMisconfiguredError)
    return new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "The officer database tools are misconfigured.",
    });

  const sqlState = (cause as { code?: unknown } | null)?.code;
  const message = cause instanceof Error ? cause.message : "Query failed.";
  if (sqlState === "42501" || sqlState === "25006")
    return new TRPCError({ code: "FORBIDDEN", message });
  if (sqlState === "57014")
    return new TRPCError({ code: "TIMEOUT", message: "The query timed out." });
  // The cursor wrapper turns a write, a second statement or a writable CTE
  // into a syntax (42601) or unsupported-feature (0A000) error before the
  // grants are reached. Say why, so a model does not retry variations.
  if (sqlState === "42601" || sqlState === "0A000")
    return new TRPCError({
      code: "BAD_REQUEST",
      message: `${message}. Send one read-only SELECT, VALUES or WITH query.`,
    });
  if (typeof sqlState === "string" && sqlState.startsWith("42"))
    return new TRPCError({ code: "BAD_REQUEST", message });
  return new TRPCError({
    code: "INTERNAL_SERVER_ERROR",
    message: "Query failed.",
  });
}

async function runOfficerTool<T>(
  tool: ToolName,
  session: Session | null,
  context: McpSqlToolContext,
  details: { sqlQuery?: string; target?: string },
  work: () => Promise<T>,
): Promise<T> {
  let result: T | undefined;
  let error: TRPCError | undefined;
  try {
    if (!session?.user) throw new TRPCError({ code: "UNAUTHORIZED" });
    const permissions = await loadPermissionsForUser(session.user.id);
    if (!permissions.IS_OFFICER) throw new TRPCError({ code: "FORBIDDEN" });
    result = await work();
  } catch (cause) {
    error = toToolError(cause);
  }

  try {
    await recordMcpActivity({
      actorUserId: session?.user.id ?? null,
      clientId: context.clientId,
      clientName: context.clientName,
      errorCode: error?.code ?? null,
      outcome: !error
        ? "allowed"
        : deniedCodes.includes(error.code)
          ? "denied"
          : "failed",
      sqlQuery: details.sqlQuery,
      target: details.target,
      tool,
    });
  } catch (cause) {
    // Keep the original failure; but never hand back data that was not logged.
    if (!error) throw cause;
  }
  if (error) throw error;
  return result as T;
}

export function listTables(
  session: Session | null,
  context: McpSqlToolContext = {},
): Promise<McpTableSummary[]> {
  return runOfficerTool("forge_list_tables", session, context, {}, async () => {
    const rows = await queryReadonly<{
      name: string;
      whole: boolean;
      any: boolean;
      estimated_rows: number;
    }>(
      `SELECT c.relname AS name,
              has_table_privilege(c.oid, 'SELECT') AS whole,
              has_any_column_privilege(c.oid, 'SELECT') AS any,
              c.reltuples::float8 AS estimated_rows
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
        ORDER BY c.relname`,
    );
    return rows.map((row) => ({
      access: row.whole ? "full" : row.any ? "partial" : "none",
      // -1 means "never analyzed", not "empty".
      estimatedRows:
        row.estimated_rows < 0 ? null : Math.round(row.estimated_rows),
      name: row.name,
    }));
  });
}

const constraintKinds: Record<string, McpConstraintDescription["kind"]> = {
  c: "check",
  f: "foreign_key",
  p: "primary_key",
  u: "unique",
  x: "exclusion",
};

export async function describeTable(
  session: Session | null,
  input: unknown,
  context: McpSqlToolContext = {},
): Promise<McpTableDescription> {
  const parsed = describeTableInputSchema.safeParse(input);
  const table = parsed.success ? parsed.data.table : undefined;
  return runOfficerTool(
    "forge_describe_table",
    session,
    context,
    { target: table },
    async () => {
      if (!table)
        throw new TRPCError({ code: "BAD_REQUEST", message: "Name a table." });

      const columns = await queryReadonly<{
        name: string;
        type: string;
        nullable: boolean;
        default: string | null;
        readable: boolean;
      }>(
        `SELECT a.attname AS name,
                format_type(a.atttypid, a.atttypmod) AS type,
                NOT a.attnotnull AS nullable,
                pg_get_expr(d.adbin, d.adrelid) AS default,
                has_column_privilege(c.oid, a.attnum, 'SELECT') AS readable
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_attribute a ON a.attrelid = c.oid
           LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
          WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
            AND c.relname = $1 AND a.attnum > 0 AND NOT a.attisdropped
          ORDER BY a.attnum`,
        [table],
      );
      if (columns.length === 0)
        throw new TRPCError({
          code: "NOT_FOUND",
          message: `No table named ${table} in the public schema.`,
        });

      const constraints = await queryReadonly<{
        name: string;
        kind: string;
        definition: string;
        on_table: string;
        references_table: string | null;
      }>(
        `SELECT con.conname AS name,
                con.contype::text AS kind,
                pg_get_constraintdef(con.oid) AS definition,
                own.relname AS on_table,
                ref.relname AS references_table
           FROM pg_constraint con
           JOIN pg_class own ON own.oid = con.conrelid
           LEFT JOIN pg_class ref ON ref.oid = con.confrelid
           JOIN pg_namespace n ON n.oid = own.relnamespace
          WHERE n.nspname = 'public'
            AND (own.relname = $1 OR (con.contype = 'f' AND ref.relname = $1))
          ORDER BY con.conname`,
        [table],
      );

      const withheld = MCP_WITHHELD_COLUMNS[table] ?? [];
      return {
        columns: columns.map((column) => ({
          default: column.default,
          ...(column.readable
            ? {}
            : {
                hidden: withheld.includes(column.name)
                  ? ("withheld" as const)
                  : ("not_granted" as const),
              }),
          name: column.name,
          nullable: column.nullable,
          type: column.type,
        })),
        constraints: constraints
          .filter((c) => c.on_table === table)
          .flatMap((c) => {
            const kind = constraintKinds[c.kind];
            return kind
              ? [{ definition: c.definition, kind, name: c.name }]
              : [];
          }),
        name: table,
        referencedBy: constraints
          .filter((c) => c.on_table !== table)
          .map((c) => ({
            definition: c.definition,
            name: c.name,
            table: c.on_table,
          })),
      };
    },
  );
}

export async function queryDatabase(
  session: Session | null,
  input: unknown,
  context: McpSqlToolContext = {},
): Promise<ReadonlyQueryResult> {
  const parsed = queryDatabaseInputSchema.safeParse(input);
  const sql = parsed.success ? parsed.data.sql : undefined;
  return runOfficerTool(
    "forge_query_database",
    session,
    context,
    { sqlQuery: sql },
    async () => {
      if (!sql)
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "Send one SQL query of at most 65,536 characters.",
        });
      return runReadonlySql(sql);
    },
  );
}
