import { randomUUID } from "node:crypto";
import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import type * as ReadonlyClientModule from "../readonly-client";
import type { DisposableDatabase } from "../testing";
import {
  applyMcpReadonlyRole,
  MCP_CREDENTIAL_COLUMN_PATTERN,
  MCP_CREDENTIAL_LOOKALIKE_COLUMNS,
  MCP_READONLY_ROLE,
  MCP_WITHHELD_COLUMNS,
} from "../mcp-readonly";
import { canRunDatabaseTests, provisionDisposableDatabase } from "../testing";

const runLocally = canRunDatabaseTests();
// A test login that holds the role, so the role itself stays NOLOGIN and any
// administrator-set password on a developer's cluster is left alone.
const login = `forge_mcp_ro_test_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
const password = randomUUID();
const fixtureUserId = randomUUID();
let disposable: DisposableDatabase;
let readonlyUrl: string;
let readonly: typeof ReadonlyClientModule;

function admin() {
  return disposable.client;
}

async function userCount() {
  const result = await admin().query<{ count: string }>(
    "SELECT count(*) AS count FROM auth_user",
  );
  return Number(result.rows[0]?.count);
}

beforeAll(async () => {
  if (!runLocally) return;
  disposable = await provisionDisposableDatabase("forge_mcp_readonly");
  await applyMcpReadonlyRole(admin());
  await admin().query(
    `CREATE ROLE ${login} LOGIN PASSWORD '${password}' IN ROLE ${MCP_READONLY_ROLE}`,
  );
  await admin().query(
    "INSERT INTO auth_user (id, discord_user_id) VALUES ($1, '123456789012345678')",
    [fixtureUserId],
  );
  const url = new URL(disposable.url);
  url.username = login;
  url.password = password;
  readonlyUrl = url.toString();
  vi.stubEnv("MCP_READONLY_DATABASE_URL", readonlyUrl);
  readonly = await import("../readonly-client");
}, 120_000);

afterAll(async () => {
  vi.unstubAllEnvs();
  if (!runLocally) return;
  await admin().query(`DROP ROLE IF EXISTS ${login}`);
  await disposable.drop();
});

describe.runIf(runLocally)("forge_mcp_readonly grants", () => {
  it("can rerun, and reads every public table: whole-table unless it holds a secret", async () => {
    const rerun = await applyMcpReadonlyRole(admin());
    const tables = await admin().query<{
      name: string;
      whole: boolean;
      any: boolean;
    }>(
      `SELECT c.relname AS name,
              has_table_privilege($1, c.oid, 'SELECT') AS whole,
              has_any_column_privilege($1, c.oid, 'SELECT') AS any
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')`,
      [MCP_READONLY_ROLE],
    );

    expect(tables.rows.length).toBeGreaterThan(50);
    expect(tables.rows.filter((t) => !t.any).map((t) => t.name)).toEqual([]);
    for (const table of tables.rows)
      expect([table.name, table.whole]).toEqual([
        table.name,
        !(table.name in MCP_WITHHELD_COLUMNS),
      ]);
    expect(rerun.partialTables.map((t) => t.table).sort()).toEqual(
      Object.keys(MCP_WITHHELD_COLUMNS).sort(),
    );
  });

  it("withholds exactly the listed credential columns", async () => {
    for (const [table, columns] of Object.entries(MCP_WITHHELD_COLUMNS)) {
      const result = await admin().query<{ column: string; readable: boolean }>(
        `SELECT a.attname AS column,
                has_column_privilege($1, a.attrelid, a.attnum, 'SELECT') AS readable
           FROM pg_attribute a
          WHERE a.attrelid = $2::regclass AND a.attnum > 0 AND NOT a.attisdropped`,
        [MCP_READONLY_ROLE, `public.${table}`],
      );
      for (const { column, readable } of result.rows)
        expect([table, column, readable]).toEqual([
          table,
          column,
          !columns.includes(column),
        ]);
    }
  });

  it("forces a decision on every column that looks like a credential", async () => {
    const result = await admin().query<{ table: string; column: string }>(
      `SELECT table_name AS table, column_name AS column
         FROM information_schema.columns
        WHERE table_schema = 'public'`,
    );
    const existing = new Set(
      result.rows.map(({ table, column }) => `${table}.${column}`),
    );
    const decided = new Set(
      [MCP_WITHHELD_COLUMNS, MCP_CREDENTIAL_LOOKALIKE_COLUMNS].flatMap((list) =>
        Object.entries(list).flatMap(([table, columns]) =>
          columns.map((column) => `${table}.${column}`),
        ),
      ),
    );

    const undecided = [...existing].filter(
      (name) =>
        MCP_CREDENTIAL_COLUMN_PATTERN.test(name.split(".")[1] ?? "") &&
        !decided.has(name),
    );
    expect(undecided).toEqual([]);
    // A typo in either list would silently decide nothing.
    expect([...decided].filter((name) => !existing.has(name))).toEqual([]);
  });

  it("defaults the role to read-only transactions with a timeout", async () => {
    const result = await admin().query<{ settings: string[] }>(
      `SELECT s.setconfig AS settings
         FROM pg_db_role_setting s
         JOIN pg_roles r ON r.oid = s.setrole
        WHERE r.rolname = $1 AND s.setdatabase = 0`,
      [MCP_READONLY_ROLE],
    );
    expect(result.rows[0]?.settings).toEqual(
      expect.arrayContaining([
        "default_transaction_read_only=on",
        "statement_timeout=5s",
      ]),
    );
  });

  it("cannot write even on a plain connection, outside the query runner", async () => {
    const client = new Client({ connectionString: readonlyUrl });
    await client.connect();
    try {
      // Read-write transaction on purpose: the grants alone must refuse.
      await client.query("SET default_transaction_read_only = off");
      for (const statement of [
        "INSERT INTO auth_user (id, discord_user_id) VALUES (gen_random_uuid(), '123456789012345679')",
        `UPDATE auth_user SET name = 'changed' WHERE id = '${fixtureUserId}'`,
        `DELETE FROM auth_user WHERE id = '${fixtureUserId}'`,
        "TRUNCATE auth_user CASCADE",
        "CREATE TABLE public.mcp_written (id int)",
        "DROP TABLE auth_user CASCADE",
        "COPY auth_user TO PROGRAM 'id'",
      ])
        await expect(client.query(statement), statement).rejects.toThrow();
    } finally {
      await client.end();
    }
    expect(await userCount()).toBe(1);
  });
});

describe.runIf(runLocally)("runReadonlySql", () => {
  it("returns JSON-safe rows with column types", async () => {
    const result = await readonly.runReadonlySql(
      "select 1 as one, timestamptz '2026-01-02 03:04:05+00' as at, '\\x00ff'::bytea as bytes;",
    );
    expect(result).toEqual({
      columns: [
        { name: "one", type: "integer" },
        { name: "at", type: "timestamp with time zone" },
        { name: "bytes", type: "bytea" },
      ],
      rows: [[1, "2026-01-02T03:04:05.000Z", "\\x00ff"]],
      truncated: false,
    });
  });

  it("reads ordinary columns and refuses withheld ones, including through select *", async () => {
    await expect(
      readonly.runReadonlySql("select id from auth_session"),
    ).resolves.toMatchObject({ rows: [] });
    for (const sql of [
      "select session_token from auth_session",
      "select * from auth_session",
      "select access_token from auth_account",
      "select token from knight_hacks_project_claim_link",
    ])
      await expect(readonly.runReadonlySql(sql), sql).rejects.toMatchObject({
        code: "42501",
      });
  });

  it("refuses writes and escape attempts, and leaves the data unchanged", async () => {
    const before = await userCount();
    for (const sql of [
      "insert into auth_user (id, discord_user_id) values (gen_random_uuid(), '123456789012345679')",
      "select 1; delete from auth_user",
      "commit; delete from auth_user",
      "with gone as (delete from auth_user returning id) select * from gone",
      "select set_config('transaction_read_only', 'off', false), 1",
      "select * from auth_user for update",
      "select pg_read_file('/etc/passwd')",
      "select lo_import('/etc/passwd')",
      "copy auth_user to program 'id'",
    ])
      await expect(readonly.runReadonlySql(sql), sql).rejects.toThrow();
    expect(await userCount()).toBe(before);
  });

  it("cancels a query that runs past the timeout", async () => {
    await expect(
      readonly.runReadonlySql("select pg_sleep(5)", {
        ...readonly.DEFAULT_READONLY_QUERY_LIMITS,
        timeoutMs: 200,
      }),
    ).rejects.toMatchObject({ code: "57014" });
  });

  it("caps rows and bytes, and says so", async () => {
    const many = await readonly.runReadonlySql(
      "select generate_series(1, 500) as n",
    );
    expect(many.rows).toHaveLength(200);
    expect(many.truncated).toBe(true);

    const wide = await readonly.runReadonlySql(
      "select repeat('x', 5000) as filler from generate_series(1, 100)",
    );
    expect(wide.truncated).toBe(true);
    expect(wide.rows.length).toBeGreaterThan(0);
    expect(wide.rows.length).toBeLessThan(100);
  });

  it("drops session-level advisory locks when the query ends", async () => {
    await readonly.runReadonlySql("select pg_advisory_lock(4242) is null");
    let held = 1;
    for (let attempt = 0; attempt < 20 && held > 0; attempt++) {
      const result = await admin().query<{ count: string }>(
        "SELECT count(*) AS count FROM pg_locks WHERE locktype = 'advisory' AND objid = 4242",
      );
      held = Number(result.rows[0]?.count);
      if (held > 0) await new Promise((resolve) => setTimeout(resolve, 100));
    }
    expect(held).toBe(0);
  });

  it("runs trusted catalog reads with parameters", async () => {
    await expect(
      readonly.queryReadonly<{ user: string }>(
        "select current_user as user where $1::int = 1",
        [1],
      ),
    ).resolves.toEqual([{ user: login }]);
  });
});

describe.runIf(runLocally)("read-only login configuration", () => {
  it("is disabled, with no fallback, when the URL is unset", async () => {
    vi.stubEnv("MCP_READONLY_DATABASE_URL", undefined);
    try {
      await expect(readonly.runReadonlySql("select 1")).rejects.toBeInstanceOf(
        readonly.ReadonlyDatabaseNotConfiguredError,
      );
    } finally {
      vi.stubEnv("MCP_READONLY_DATABASE_URL", readonlyUrl);
    }
  });

  it("refuses a login that could see past the grants", async () => {
    // The test database's own URL is a superuser that owns every table.
    vi.stubEnv("MCP_READONLY_DATABASE_URL", disposable.url);
    try {
      await expect(readonly.runReadonlySql("select 1")).rejects.toBeInstanceOf(
        readonly.ReadonlyDatabaseMisconfiguredError,
      );
    } finally {
      vi.stubEnv("MCP_READONLY_DATABASE_URL", readonlyUrl);
    }
  });
});
