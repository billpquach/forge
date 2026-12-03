/**
 * Creates the `forge_mcp_readonly` role when missing and resets its grants in
 * the database `DATABASE_URL` points at. Run it as an administrator:
 *
 *   pnpm db:mcp-readonly
 *
 * Then, once per cluster, give the role a login and hand that login to Blade:
 *
 *   ALTER ROLE forge_mcp_readonly LOGIN PASSWORD '<generated>';
 *   MCP_READONLY_DATABASE_URL=postgresql://forge_mcp_readonly:<generated>@<host>/<db>
 *
 * Rerun this after every deploy that adds a table or column; grants name what
 * exists now. Rerunning never touches the login or password. See
 * `src/mcp-readonly.ts` for what is withheld and why this is not a migration.
 */
import { db } from "../src/client";
import { applyMcpReadonlyRole, MCP_READONLY_ROLE } from "../src/mcp-readonly";

const client = await db.$client.connect();
try {
  const summary = await applyMcpReadonlyRole(client);
  const lines = [
    `${MCP_READONLY_ROLE}: whole-table SELECT on ${summary.fullTables.length} tables.`,
    `${MCP_READONLY_ROLE}: column SELECT on ${summary.partialTables.length} tables, withholding:`,
    ...summary.partialTables.map(
      ({ table, withheld }) => `  ${table}: ${withheld.join(", ") || "(none)"}`,
    ),
  ];
  process.stdout.write(`${lines.join("\n")}\n`);
} finally {
  client.release();
  await db.$client.end();
}
