import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import type { Session } from "@forge/auth/server";
import type { db as DatabaseClient } from "@forge/db/client";
import type { DisposableDatabase } from "@forge/db/testing";
import { eq } from "@forge/db";
import {
  applyMcpReadonlyRole,
  MCP_READONLY_ROLE,
} from "@forge/db/mcp-readonly";
import { Permissions, Roles, User } from "@forge/db/schemas/auth";
import { McpActivity } from "@forge/db/schemas/mcp-activity";
import {
  canRunDatabaseTests,
  provisionDisposableDatabase,
} from "@forge/db/testing";

import type * as SqlToolsModule from "../../utils/mcp/sql-tools";
import { permissionBitstring } from "../support/permissions";

const runLocally = canRunDatabaseTests();
const officerId = randomUUID();
const memberId = randomUUID();
const roleId = randomUUID();
const clientId = `mcp-643-test-${randomUUID()}`;
const login = `forge_mcp_api_test_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
const password = randomUUID();
let disposable: DisposableDatabase | undefined;
let db: typeof DatabaseClient | undefined;
let tools: typeof SqlToolsModule;

function sessionFor(userId: string): Session {
  const createdAt = new Date();
  return {
    user: {
      id: userId,
      name: "MCP SQL fixture",
      email: "mcp-sql-fixture@example.test",
      emailVerified: true,
      image: null,
      createdAt,
      updatedAt: createdAt,
      discordUserId: `fixture-${userId}`,
    },
    session: {
      id: `fixture-${userId}`,
      userId,
      token: "synthetic-test-session",
      createdAt,
      updatedAt: createdAt,
      expiresAt: new Date(createdAt.getTime() + 60_000),
      ipAddress: null,
      userAgent: null,
    },
  };
}

async function activity() {
  if (!db) throw new Error("database not ready");
  return db
    .select({
      outcome: McpActivity.outcome,
      errorCode: McpActivity.errorCode,
      sqlQuery: McpActivity.sqlQuery,
      target: McpActivity.target,
      tool: McpActivity.tool,
    })
    .from(McpActivity)
    .where(eq(McpActivity.clientId, clientId))
    .orderBy(McpActivity.createdAt);
}

beforeAll(async () => {
  if (!runLocally) return;
  disposable = await provisionDisposableDatabase("forge_mcp_sql_tools");
  await applyMcpReadonlyRole(disposable.client);
  await disposable.client.query(
    `CREATE ROLE ${login} LOGIN PASSWORD '${password}' IN ROLE ${MCP_READONLY_ROLE}`,
  );
  const readonlyUrl = new URL(disposable.url);
  readonlyUrl.username = login;
  readonlyUrl.password = password;
  vi.stubEnv("DATABASE_URL", disposable.url);
  vi.stubEnv("MCP_READONLY_DATABASE_URL", readonlyUrl.toString());

  ({ db } = await import("@forge/db/client"));
  tools = await import("../../utils/mcp/sql-tools");
  await db.transaction(async (tx) => {
    await tx.insert(User).values(
      [officerId, memberId].map((id) => ({
        id,
        discordUserId: `mcp-fixture-${id}`,
      })),
    );
    await tx.insert(Roles).values({
      id: roleId,
      discordRoleId: `mcp-fixture-${roleId}`,
      name: "MCP SQL test officer",
      permissions: permissionBitstring("IS_OFFICER"),
    });
    await tx.insert(Permissions).values({ roleId, userId: officerId });
  });
}, 120_000);

afterAll(async () => {
  try {
    await db?.$client.end();
    await disposable?.client.query(`DROP ROLE IF EXISTS ${login}`);
    await disposable?.drop();
  } finally {
    vi.unstubAllEnvs();
  }
});

describe.runIf(runLocally)("officer database tools on PostgreSQL", () => {
  const officer = () => sessionFor(officerId);
  const context = { clientId, clientName: "integration" };

  it("lists tables with the access the role actually has", async () => {
    const tables = await tools.listTables(officer(), context);
    const byName = new Map(tables.map((t) => [t.name, t.access]));
    expect(byName.get("auth_user")).toBe("full");
    expect(byName.get("auth_session")).toBe("partial");
    expect(tables.filter((t) => t.access === "none")).toEqual([]);
  });

  it("describes a table, marking withheld columns and inbound keys", async () => {
    const table = await tools.describeTable(
      officer(),
      { table: "auth_session" },
      context,
    );
    expect(table.columns).toContainEqual(
      expect.objectContaining({ name: "session_token", hidden: "withheld" }),
    );
    expect(
      table.columns.find((c) => c.name === "user_id")?.hidden,
    ).toBeUndefined();
    expect(table.constraints.map((c) => c.kind)).toContain("primary_key");

    const user = await tools.describeTable(
      officer(),
      { table: "auth_user" },
      context,
    );
    expect(user.referencedBy.map((r) => r.table)).toContain("auth_session");
  });

  it("runs a query as the role, and refuses withheld columns and writes", async () => {
    const result = await tools.queryDatabase(
      officer(),
      { sql: "select count(*)::int as n from auth_user" },
      context,
    );
    expect(result.rows).toEqual([[2]]);

    await expect(
      tools.queryDatabase(
        officer(),
        { sql: "select session_token from auth_session" },
        context,
      ),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    // Writes stop at the cursor wrapper, before the grants are consulted.
    for (const sql of [
      "delete from auth_user",
      "with gone as (delete from auth_user returning id) select * from gone",
    ])
      await expect(
        tools.queryDatabase(officer(), { sql }, context),
        sql,
      ).rejects.toThrow(/read-only SELECT/); // BAD_REQUEST: see the activity check
    expect(
      (
        await tools.queryDatabase(
          officer(),
          { sql: "select count(*)::int from auth_user" },
          context,
        )
      ).rows,
    ).toEqual([[2]]);
  });

  it("refuses a member who is not an officer", async () => {
    await expect(
      tools.queryDatabase(sessionFor(memberId), { sql: "select 1" }, context),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("recorded every call above, with the SQL redacted and no rows", async () => {
    const rows = await activity();
    expect(rows.map((r) => [r.tool, r.outcome, r.errorCode])).toEqual([
      ["forge_list_tables", "allowed", null],
      ["forge_describe_table", "allowed", null],
      ["forge_describe_table", "allowed", null],
      ["forge_query_database", "allowed", null],
      ["forge_query_database", "denied", "FORBIDDEN"],
      ["forge_query_database", "failed", "BAD_REQUEST"],
      ["forge_query_database", "failed", "BAD_REQUEST"],
      ["forge_query_database", "allowed", null],
      ["forge_query_database", "denied", "FORBIDDEN"],
    ]);
    expect(rows[1]?.target).toBe("auth_session");
    expect(rows[4]?.sqlQuery).toBe("select session_token from auth_session");
  });
});
