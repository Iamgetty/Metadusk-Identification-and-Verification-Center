import test from "node:test";
import assert from "node:assert/strict";
import { MIGRATIONS } from "../src/schema.mjs";

const statements = MIGRATIONS.flatMap(migration => migration.statements);
const sql = statements.join("\n");

const TENANT_TABLES = [
  "tenant_registry",
  "tenant_client_binding",
  "tenant_control_audit",
  "identity",
  "registration_request",
  "identity_identifier_index",
  "identity_audit_event",
  "organization_relationship",
  "proofing_decision_reference",
  "privacy_request"
];

function statementFor(fragment) {
  return statements.find(statement => statement.includes(fragment));
}

test("every tenant-owned relation is explicitly enumerated in the RLS conformance inventory", () => {
  for (const table of TENANT_TABLES) {
    assert.match(
      sql,
      new RegExp("CREATE TABLE IF NOT EXISTS identity_state\\." + table + "\\b"),
      \`missing tenant-owned table definition: \${table}\`
    );
  }
  assert.equal(new Set(TENANT_TABLES).size, TENANT_TABLES.length);
});

test("every tenant-owned relation enables and forces row-level security", () => {
  for (const table of TENANT_TABLES) {
    const enable = statementFor(\`ALTER TABLE identity_state.\${table} ENABLE ROW LEVEL SECURITY\`);
    const force = statementFor(\`ALTER TABLE identity_state.\${table} FORCE ROW LEVEL SECURITY\`);
    assert.ok(enable, \`RLS is not enabled for \${table}\`);
    assert.ok(force, \`RLS is not forced for \${table}\`);
  }
});

test("tenant-owned data policies enforce the transaction-local tenant boundary", () => {
  for (const table of TENANT_TABLES.filter(name => name !== "tenant_client_binding")) {
    const policy = statementFor(\`CREATE POLICY tenant_isolation ON identity_state.\${table}\`);
    assert.ok(policy, \`tenant isolation policy is missing for \${table}\`);
    assert.match(policy, /USING \(tenant_id = current_setting\('app\.tenant_id', true\)\)/);
    assert.match(policy, /WITH CHECK \(tenant_id = current_setting\('app\.tenant_id', true\)\)/);
  }
});

test("caller-binding RLS is constrained to the authenticated principal and is not writable by runtime", () => {
  const policy = statementFor("CREATE POLICY caller_binding_isolation ON identity_state.tenant_client_binding");
  assert.ok(policy);
  assert.match(policy, /principal_arn = current_setting\('app\.principal_arn', true\)/);
  assert.match(policy, /WITH CHECK \(principal_arn = current_setting\('app\.principal_arn', true\)\)/);
  assert.doesNotMatch(sql, /GRANT[^\n]*INSERT[^\n]*tenant_client_binding|GRANT[^\n]*UPDATE[^\n]*tenant_client_binding|GRANT[^\n]*DELETE[^\n]*tenant_client_binding/);
});

test("the migration inventory does not silently omit tenant-owned tables from RLS enforcement", () => {
  const defined = [...sql.matchAll(/CREATE TABLE IF NOT EXISTS identity_state\.([a-z_]+)/g)]
    .map(match => match[1])
    .filter(name => name !== "schema_migrations");
  assert.deepEqual([...defined].sort(), [...TENANT_TABLES].sort());
});
