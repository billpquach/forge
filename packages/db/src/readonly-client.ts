/**
 * Connections for the officer MCP database tools.
 *
 * Every call opens its own connection as the `forge_mcp_readonly` login, runs
 * in a read-only transaction with a statement timeout, and closes the
 * connection. Closing (rather than pooling) matters: a read-only transaction
 * still allows session settings and session-level advisory locks, and neither
 * may outlive the query that took them.
 *
 * There is deliberately no fallback to `DATABASE_URL`. That login owns every
 * table and can read every credential, so a missing read-only URL disables the
 * tools instead of quietly widening them.
 */
import type { QueryConfig, QueryResultRow } from "pg";
import { Client } from "pg";

import { env } from "./env";
import { MCP_READONLY_ROLE } from "./mcp-readonly";

export class ReadonlyDatabaseNotConfiguredError extends Error {
  constructor() {
    super(
      "MCP_READONLY_DATABASE_URL is not set, so the officer database tools are disabled.",
    );
    this.name = "ReadonlyDatabaseNotConfiguredError";
  }
}

/** The configured login is not the read-only role, or could write. */
export class ReadonlyDatabaseMisconfiguredError extends Error {
  constructor(reason: string) {
    super(`MCP_READONLY_DATABASE_URL is misconfigured: ${reason}`);
    this.name = "ReadonlyDatabaseMisconfiguredError";
  }
}

export interface ReadonlyQueryLimits {
  maxBytes: number;
  maxRows: number;
  timeoutMs: number;
}

export const DEFAULT_READONLY_QUERY_LIMITS: ReadonlyQueryLimits = {
  maxBytes: 256 * 1024,
  maxRows: 200,
  timeoutMs: 5_000,
};

export interface ReadonlyQueryColumn {
  name: string;
  type: string;
}

export interface ReadonlyQueryResult {
  columns: ReadonlyQueryColumn[];
  rows: unknown[][];
  /** True when rows were dropped to stay within the row or byte limit. */
  truncated: boolean;
}

function readonlyConnectionString() {
  const url = env.MCP_READONLY_DATABASE_URL;
  if (!url) throw new ReadonlyDatabaseNotConfiguredError();
  return url;
}

/**
 * Refuses a login that could see more than the role grants: a superuser, a
 * table owner (owners ignore column grants), or one without the role.
 */
async function assertReadonlyIdentity(client: Client) {
  let identity: {
    is_superuser: boolean;
    has_role: boolean;
    owns_tables: boolean;
  };
  try {
    const result = await client.query<typeof identity>(
      `SELECT r.rolsuper AS is_superuser,
              pg_has_role(current_user, $1, 'USAGE') AS has_role,
              EXISTS (
                SELECT 1
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public'
                   AND pg_has_role(current_user, c.relowner, 'USAGE')
              ) AS owns_tables
         FROM pg_roles r
        WHERE r.rolname = current_user`,
      [MCP_READONLY_ROLE],
    );
    const row = result.rows[0];
    if (!row)
      throw new ReadonlyDatabaseMisconfiguredError(
        "current_user is not a role",
      );
    identity = row;
  } catch (error) {
    // 42704: pg_has_role names a role that does not exist in this cluster.
    if ((error as { code?: unknown }).code === "42704")
      throw new ReadonlyDatabaseMisconfiguredError(
        `run \`pnpm db:mcp-readonly\` so the ${MCP_READONLY_ROLE} role exists`,
      );
    throw error;
  }
  if (identity.is_superuser)
    throw new ReadonlyDatabaseMisconfiguredError("the login is a superuser");
  if (identity.owns_tables)
    throw new ReadonlyDatabaseMisconfiguredError("the login owns Forge tables");
  if (!identity.has_role)
    throw new ReadonlyDatabaseMisconfiguredError(
      `the login does not have the ${MCP_READONLY_ROLE} role`,
    );
}

async function withReadonlyTransaction<T>(
  timeoutMs: number,
  work: (client: Client) => Promise<T>,
): Promise<T> {
  const client = new Client({
    application_name: "forge-mcp-readonly",
    connectionString: readonlyConnectionString(),
    connectionTimeoutMillis: 5_000,
    // Client-side backstop in case the server never answers the cancel.
    query_timeout: timeoutMs + 5_000,
  });
  // An idle connection error is emitted as an event; unhandled, it would
  // crash the process instead of failing this call.
  client.on("error", () => undefined);
  await client.connect();
  try {
    await assertReadonlyIdentity(client);
    await client.query("BEGIN READ ONLY");
    await client.query("SELECT set_config('statement_timeout', $1, true)", [
      String(timeoutMs),
    ]);
    return await work(client);
  } finally {
    // Ending the session aborts the transaction and drops session state.
    await client.end().catch(() => undefined);
  }
}

/** `pg` has honored `queryMode` since 8.11; `@types/pg` 8.16 omits it. */
interface ExtendedQueryConfig extends QueryConfig<unknown[]> {
  queryMode: "extended";
}

/**
 * The extended protocol sends one statement per message, so Postgres rejects
 * a second statement instead of running it.
 */
function extendedQuery(
  text: string,
  values: unknown[] = [],
): ExtendedQueryConfig {
  return { queryMode: "extended", text, values };
}

/** Runs a trusted, parameterized statement (catalog reads) as the role. */
export async function queryReadonly<T extends QueryResultRow>(
  text: string,
  values: unknown[] = [],
  timeoutMs = DEFAULT_READONLY_QUERY_LIMITS.timeoutMs,
): Promise<T[]> {
  return withReadonlyTransaction(timeoutMs, async (client) => {
    const result = await client.query<T>(extendedQuery(text, values));
    return result.rows;
  });
}

function toJsonValue(value: unknown): unknown {
  if (value instanceof Date)
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  if (Buffer.isBuffer(value)) return `\\x${value.toString("hex")}`;
  if (Array.isArray(value)) return value.map(toJsonValue);
  return value;
}

/**
 * Runs one officer-supplied query as the role and returns JSON-safe rows.
 *
 * The query is wrapped in a cursor, which accepts only `SELECT`, `VALUES`,
 * `TABLE` and `WITH ... SELECT`, and fetched up to the row limit so a large
 * result never fully loads. The extended protocol rejects a second statement,
 * so `select 1; commit; delete ...` fails before anything runs.
 */
export async function runReadonlySql(
  sql: string,
  limits: ReadonlyQueryLimits = DEFAULT_READONLY_QUERY_LIMITS,
): Promise<ReadonlyQueryResult> {
  const statement = sql.trim().replace(/[\s;]+$/u, "");
  return withReadonlyTransaction(limits.timeoutMs, async (client) => {
    await client.query(
      extendedQuery(
        `DECLARE forge_mcp_query NO SCROLL CURSOR FOR ${statement}`,
      ),
    );
    const fetched = await client.query<unknown[]>({
      rowMode: "array",
      text: `FETCH FORWARD ${limits.maxRows + 1} FROM forge_mcp_query`,
    });

    const typeIds = [...new Set(fetched.fields.map((f) => f.dataTypeID))];
    const types = await client.query<{ oid: number; name: string }>(
      "SELECT oid::int AS oid, format_type(oid, NULL) AS name FROM pg_type WHERE oid = ANY($1::oid[])",
      [typeIds],
    );
    const typeNames = new Map(types.rows.map((t) => [t.oid, t.name]));

    let truncated = fetched.rows.length > limits.maxRows;
    let bytes = 0;
    const rows: unknown[][] = [];
    for (const row of fetched.rows.slice(0, limits.maxRows)) {
      const jsonRow = row.map(toJsonValue);
      bytes += Buffer.byteLength(JSON.stringify(jsonRow));
      if (bytes > limits.maxBytes) {
        truncated = true;
        break;
      }
      rows.push(jsonRow);
    }

    return {
      columns: fetched.fields.map((field) => ({
        name: field.name,
        type: typeNames.get(field.dataTypeID) ?? "unknown",
      })),
      rows,
      truncated,
    };
  });
}
