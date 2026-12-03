/**
 * The Postgres role behind the officer MCP database tools (`forge_list_tables`,
 * `forge_describe_table`, `forge_query_database`).
 *
 * The role is the security boundary, not the SQL the tools send. It can read
 * every table in `public` except the credential columns below, and it can
 * write nothing. Officers get raw data everywhere else; the withheld columns
 * are bearer secrets (or hashes of them) that would otherwise travel to a
 * third-party AI provider with every query that touched them.
 *
 * Production's migration user cannot create roles, so this is not a migration.
 * An administrator runs `pnpm db:mcp-readonly` once to create the role and
 * apply its grants, sets `LOGIN` and a password themselves, and puts the login
 * in `MCP_READONLY_DATABASE_URL`. Rerun it after any deploy that adds a table:
 * grants name existing tables, so a new table stays unreadable until then, and
 * `forge_list_tables` reports it as `none` in the meantime.
 */
import type { ClientBase } from "pg";

export const MCP_READONLY_ROLE = "forge_mcp_readonly";

/** Applied as role defaults; the read-only client also sets both per query. */
const ROLE_SETTINGS = {
  default_transaction_read_only: "on",
  statement_timeout: "5s",
} as const;

/**
 * Credential columns the role is never granted, keyed by table.
 *
 * A table listed here is granted column by column; every other table gets a
 * whole-table grant. Postgres cannot revoke one column from a whole-table
 * grant, so this split is the only way to withhold a column.
 */
export const MCP_WITHHELD_COLUMNS: Readonly<Record<string, readonly string[]>> =
  {
    auth_account: ["access_token", "refresh_token", "id_token"],
    auth_session: ["session_token"],
    auth_verification: ["value"],
    knight_hacks_hackathon_portal_authorization_code: [
      "code_hash",
      "code_challenge",
    ],
    knight_hacks_hackathon_portal_session: [
      "access_token_hash",
      "refresh_token_hash",
    ],
    knight_hacks_hackathon_portal_session_credential: ["token_hash"],
    knight_hacks_hacker_check_in_pass: ["token_hash"],
    knight_hacks_guest_judge_session: ["token_hash"],
    // Plaintext and officer-recoverable in Blade for manual delivery, but a
    // live claim credential all the same.
    knight_hacks_project_claim_link: ["token"],
  };

/**
 * Column names that look like credentials and are not, so they stay readable.
 * Deduplication fingerprints and worker lease ids authenticate nothing.
 *
 * Every column whose name matches {@link MCP_CREDENTIAL_COLUMN_PATTERN} must be
 * withheld or listed here; a test fails on any column that is neither, so a
 * new secret column cannot become readable without someone deciding it.
 */
export const MCP_CREDENTIAL_LOOKALIKE_COLUMNS: Readonly<
  Record<string, readonly string[]>
> = {
  // Worker fencing ids: they prove which worker holds a lease or a delivery
  // claim, and nothing outside the worker that minted them accepts them.
  knight_hacks_event: [
    "sync_lease_token",
    "discord_outbound_attempt_token",
    "google_outbound_attempt_token",
    "creation_payload_hash",
  ],
  knight_hacks_event_publication_work: ["lease_token"],
  knight_hacks_form_callback_execution: ["lease_token"],
  knight_hacks_hacker_discord_role_grant: ["lease_token"],
  knight_hacks_hacker_discord_role_grant_attempt: ["attempt_token"],
  knight_hacks_judging_schedule_job: ["lease_token"],
  knight_hacks_job: ["delivery_claim_token", "identity_hash"],
  knight_hacks_job_digest: ["claim_token"],
  knight_hacks_job_source: ["claim_token", "board_key_hash"],
  // Deduplication and idempotency fingerprints of non-secret content.
  email_send: ["content_hash", "audience_hash"],
  knight_hacks_issue: ["creation_hash"],
  knight_hacks_job_observation: ["external_id_hash"],
  knight_hacks_hacker_participant_command: ["payload_hash"],
  // Protocol metadata next to withheld secrets, not secrets themselves.
  knight_hacks_hackathon_portal_authorization_code: ["code_challenge_method"],
  knight_hacks_hackathon_portal_session_credential: ["token_kind"],
};

export const MCP_CREDENTIAL_COLUMN_PATTERN =
  /token|secret|password|hash|code_challenge/;

export interface McpReadonlyGrantSummary {
  /** Tables granted whole-table SELECT. */
  fullTables: string[];
  /** Tables granted column by column, with the columns withheld from each. */
  partialTables: { table: string; withheld: string[] }[];
}

async function ensureRole(client: ClientBase) {
  // Roles are cluster-wide while grants are per database, so the role often
  // already exists (another database, an earlier run). Two first runs at once
  // (the db and api test suites on a fresh server) race on CREATE ROLE: the
  // second blocks on the first's uncommitted row, then fails with
  // unique_violation rather than duplicate_object. Either means it exists.
  await client.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${MCP_READONLY_ROLE}') THEN
        CREATE ROLE ${MCP_READONLY_ROLE} NOLOGIN;
      END IF;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END
    $$;
  `);

  // Only write settings that differ: concurrent ALTER ROLE on the same role
  // fails with "tuple concurrently updated", and reruns should not write.
  const current = await client.query<{ setting: string }>(
    `SELECT unnest(s.setconfig) AS setting
       FROM pg_db_role_setting s
       JOIN pg_roles r ON r.oid = s.setrole
      WHERE r.rolname = $1 AND s.setdatabase = 0`,
    [MCP_READONLY_ROLE],
  );
  const applied = new Set(current.rows.map((row) => row.setting));
  for (const [name, value] of Object.entries(ROLE_SETTINGS)) {
    if (applied.has(`${name}=${value}`)) continue;
    await client.query(
      `ALTER ROLE ${MCP_READONLY_ROLE} SET ${name} = ${client.escapeLiteral(value)}`,
    );
  }
}

/**
 * Creates the role when missing and resets its grants in the connected
 * database to exactly: read every `public` table, minus withheld columns.
 *
 * Safe to rerun. It never sets `LOGIN` or a password and never changes an
 * existing role's login, so an administrator's credentials survive reruns.
 * Must run as a role that can create roles and owns (or may grant on) the
 * Forge tables.
 */
export async function applyMcpReadonlyRole(
  client: ClientBase,
): Promise<McpReadonlyGrantSummary> {
  await client.query("BEGIN");
  try {
    await ensureRole(client);
    const role = MCP_READONLY_ROLE;

    // Revoking table privileges also revokes column privileges, so each run
    // starts from nothing and a column removed from the withheld list is
    // granted, while one added to it loses its grant.
    await client.query(
      `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ${role}`,
    );
    await client.query(
      `REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ${role}`,
    );
    await client.query(`GRANT USAGE ON SCHEMA public TO ${role}`);

    const columns = await client.query<{ table: string; column: string }>(
      `SELECT c.relname AS table, a.attname AS column
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_attribute a ON a.attrelid = c.oid
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p')
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY c.relname, a.attnum`,
    );
    const tables = new Map<string, string[]>();
    for (const { table, column } of columns.rows) {
      tables.set(table, [...(tables.get(table) ?? []), column]);
    }

    const summary: McpReadonlyGrantSummary = {
      fullTables: [],
      partialTables: [],
    };
    for (const [table, tableColumns] of tables) {
      const quotedTable = `public.${client.escapeIdentifier(table)}`;
      const withheldNames = MCP_WITHHELD_COLUMNS[table];
      if (!withheldNames) {
        await client.query(`GRANT SELECT ON ${quotedTable} TO ${role}`);
        summary.fullTables.push(table);
        continue;
      }
      const withheld = tableColumns.filter((c) => withheldNames.includes(c));
      const readable = tableColumns.filter((c) => !withheldNames.includes(c));
      if (readable.length > 0) {
        const list = readable.map((c) => client.escapeIdentifier(c)).join(", ");
        await client.query(
          `GRANT SELECT (${list}) ON ${quotedTable} TO ${role}`,
        );
      }
      summary.partialTables.push({ table, withheld });
    }

    await client.query("COMMIT");
    return summary;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  }
}
