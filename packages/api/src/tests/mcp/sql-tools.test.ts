import { TRPCError } from "@trpc/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Session } from "@forge/auth/server";

import {
  describeTable,
  listTables,
  queryDatabase,
} from "../../utils/mcp/sql-tools";
import { mergePermissionBitstrings } from "../../utils/permissions";
import { permissionBitstring } from "../support/permissions";

const mocks = vi.hoisted(() => {
  class ReadonlyDatabaseNotConfiguredError extends Error {}
  class ReadonlyDatabaseMisconfiguredError extends Error {}
  return {
    ReadonlyDatabaseMisconfiguredError,
    ReadonlyDatabaseNotConfiguredError,
    loadPermissionsForUser: vi.fn(),
    queryReadonly: vi.fn(),
    recordMcpActivity: vi.fn(),
    runReadonlySql: vi.fn(),
  };
});
vi.mock("@forge/db/readonly-client", () => ({
  ReadonlyDatabaseMisconfiguredError: mocks.ReadonlyDatabaseMisconfiguredError,
  ReadonlyDatabaseNotConfiguredError: mocks.ReadonlyDatabaseNotConfiguredError,
  queryReadonly: mocks.queryReadonly,
  runReadonlySql: mocks.runReadonlySql,
}));
vi.mock("../../utils/permissions-db", () => ({
  loadPermissionsForUser: mocks.loadPermissionsForUser,
}));
vi.mock("../../utils/mcp/activity", () => ({
  recordMcpActivity: mocks.recordMcpActivity,
}));

const now = new Date("2026-12-01T00:00:00Z");
const session: Session = {
  session: {
    id: "session",
    userId: "officer",
    token: "fixture-token",
    expiresAt: now,
    createdAt: now,
    updatedAt: now,
    ipAddress: null,
    userAgent: null,
  },
  user: {
    id: "officer",
    name: "Officer",
    email: "officer@example.com",
    emailVerified: true,
    image: null,
    createdAt: now,
    updatedAt: now,
    discordUserId: "123",
  },
};
const context = { clientId: "client", clientName: "Claude" };
const queryResult = { columns: [], rows: [], truncated: false };

function grant(...keys: Parameters<typeof permissionBitstring>) {
  mocks.loadPermissionsForUser.mockResolvedValue(
    mergePermissionBitstrings([permissionBitstring(...keys)]),
  );
}

function sqlError(code: string, message = `sql ${code}`) {
  return Object.assign(new Error(message), { code });
}

beforeEach(() => {
  vi.resetAllMocks();
  grant("IS_OFFICER");
  mocks.recordMcpActivity.mockResolvedValue(undefined);
  mocks.runReadonlySql.mockResolvedValue(queryResult);
});

describe("officer gate", () => {
  it("refuses a missing session before touching the database, and records it", async () => {
    await expect(
      queryDatabase(null, { sql: "select 1" }, context),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(mocks.loadPermissionsForUser).not.toHaveBeenCalled();
    expect(mocks.runReadonlySql).not.toHaveBeenCalled();
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith({
      actorUserId: null,
      clientId: "client",
      clientName: "Claude",
      errorCode: "UNAUTHORIZED",
      outcome: "denied",
      sqlQuery: "select 1",
      target: undefined,
      tool: "forge_query_database",
    });
  });

  it.each([
    ["no roles", []],
    ["a non-officer permission", ["READ_CLUB_DATA"]],
  ] as const)("refuses a member with %s", async (_, keys) => {
    grant(...keys);
    await expect(listTables(session, context)).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    expect(mocks.queryReadonly).not.toHaveBeenCalled();
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({
        actorUserId: "officer",
        errorCode: "FORBIDDEN",
        outcome: "denied",
        tool: "forge_list_tables",
      }),
    );
  });

  it("reloads permissions on every call, so a revoked officer is refused next time", async () => {
    await queryDatabase(session, { sql: "select 1" });
    grant();
    await expect(
      queryDatabase(session, { sql: "select 1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(mocks.loadPermissionsForUser).toHaveBeenCalledTimes(2);
  });
});

describe("activity", () => {
  it("records an allowed query with its SQL and never its rows", async () => {
    mocks.runReadonlySql.mockResolvedValue({
      columns: [{ name: "email", type: "text" }],
      rows: [["member@example.com"]],
      truncated: false,
    });
    await queryDatabase(session, { sql: "  select email from auth_user  " });
    expect(mocks.runReadonlySql).toHaveBeenCalledWith(
      "select email from auth_user",
    );
    const [entry] = mocks.recordMcpActivity.mock.calls[0] as [unknown];
    expect(entry).toMatchObject({
      outcome: "allowed",
      sqlQuery: "select email from auth_user",
      tool: "forge_query_database",
    });
    expect(JSON.stringify(entry)).not.toContain("member@example.com");
  });

  it("returns nothing when the call cannot be recorded", async () => {
    mocks.recordMcpActivity.mockRejectedValue(new Error("db down"));
    await expect(queryDatabase(session, { sql: "select 1" })).rejects.toThrow(
      "db down",
    );
  });

  it("keeps the original refusal when recording it also fails", async () => {
    grant();
    mocks.recordMcpActivity.mockRejectedValue(new Error("db down"));
    await expect(
      queryDatabase(session, { sql: "select 1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });
});

describe("queryDatabase errors", () => {
  it.each([
    [sqlError("42501"), "FORBIDDEN", "denied"],
    [sqlError("25006"), "FORBIDDEN", "denied"],
    [sqlError("57014"), "TIMEOUT", "failed"],
    [sqlError("42601"), "BAD_REQUEST", "failed"],
    [sqlError("0A000"), "BAD_REQUEST", "failed"],
    [sqlError("42P01"), "BAD_REQUEST", "failed"],
    [
      new mocks.ReadonlyDatabaseNotConfiguredError(),
      "PRECONDITION_FAILED",
      "failed",
    ],
    [
      new mocks.ReadonlyDatabaseMisconfiguredError(),
      "INTERNAL_SERVER_ERROR",
      "failed",
    ],
    [
      sqlError("08006", "connection to 10.0.0.5 lost"),
      "INTERNAL_SERVER_ERROR",
      "failed",
    ],
  ])("maps %s to %s (%s)", async (cause, code, outcome) => {
    mocks.runReadonlySql.mockRejectedValue(cause);
    const error = await queryDatabase(session, { sql: "select 1" }).catch(
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(TRPCError);
    expect(error).toMatchObject({ code });
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({ errorCode: code, outcome }),
    );
  });

  it("does not leak infrastructure details from unexpected errors", async () => {
    mocks.runReadonlySql.mockRejectedValue(
      sqlError("08006", "connection to 10.0.0.5 lost"),
    );
    await expect(
      queryDatabase(session, { sql: "select 1" }),
    ).rejects.toMatchObject({ message: "Query failed." });
  });

  it.each([
    {},
    { sql: "   " },
    { sql: "x".repeat(65_537) },
    { sql: "select 1", extra: 1 },
  ])("rejects malformed input %#", async (input) => {
    await expect(queryDatabase(session, input)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    expect(mocks.runReadonlySql).not.toHaveBeenCalled();
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: "failed", sqlQuery: undefined }),
    );
  });
});

describe("listTables", () => {
  it("reports full, partial and unreadable tables", async () => {
    mocks.queryReadonly.mockResolvedValue([
      { name: "auth_session", whole: false, any: true, estimated_rows: 12.4 },
      { name: "auth_user", whole: true, any: true, estimated_rows: 300 },
      { name: "new_table", whole: false, any: false, estimated_rows: -1 },
    ]);
    await expect(listTables(session)).resolves.toEqual([
      { access: "partial", estimatedRows: 12, name: "auth_session" },
      { access: "full", estimatedRows: 300, name: "auth_user" },
      { access: "none", estimatedRows: null, name: "new_table" },
    ]);
  });
});

describe("describeTable", () => {
  it("marks withheld and ungranted columns and splits inbound foreign keys", async () => {
    mocks.queryReadonly
      .mockResolvedValueOnce([
        {
          name: "id",
          type: "uuid",
          nullable: false,
          default: null,
          readable: true,
        },
        {
          name: "session_token",
          type: "text",
          nullable: false,
          default: null,
          readable: false,
        },
        {
          name: "added_later",
          type: "text",
          nullable: true,
          default: null,
          readable: false,
        },
      ])
      .mockResolvedValueOnce([
        {
          name: "auth_session_pkey",
          kind: "p",
          definition: "PRIMARY KEY (id)",
          on_table: "auth_session",
          references_table: null,
        },
        {
          name: "other_session_fk",
          kind: "f",
          definition: "FOREIGN KEY (session_id) REFERENCES auth_session(id)",
          on_table: "other",
          references_table: "auth_session",
        },
      ]);

    await expect(
      describeTable(session, { table: "auth_session" }),
    ).resolves.toEqual({
      columns: [
        { default: null, name: "id", nullable: false, type: "uuid" },
        {
          default: null,
          hidden: "withheld",
          name: "session_token",
          nullable: false,
          type: "text",
        },
        {
          default: null,
          hidden: "not_granted",
          name: "added_later",
          nullable: true,
          type: "text",
        },
      ],
      constraints: [
        {
          definition: "PRIMARY KEY (id)",
          kind: "primary_key",
          name: "auth_session_pkey",
        },
      ],
      name: "auth_session",
      referencedBy: [
        {
          definition: "FOREIGN KEY (session_id) REFERENCES auth_session(id)",
          name: "other_session_fk",
          table: "other",
        },
      ],
    });
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({ target: "auth_session", outcome: "allowed" }),
    );
  });

  it("returns NOT_FOUND for an unknown table", async () => {
    mocks.queryReadonly.mockResolvedValueOnce([]);
    await expect(
      describeTable(session, { table: "nope" }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(mocks.recordMcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: "failed", target: "nope" }),
    );
  });
});
