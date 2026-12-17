import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";
import { validateOperation, validateRegistration, stableRolePrincipalArn, operationAllowed } from "../src/handler.mjs";
import { MIGRATIONS } from "../src/schema.mjs";

const validRegistration = () => ({
  operation: "registerIdentity",
  tenantId: "tenant-alpha",
  clientId: "dii-first-party",
  registrationRequestRef: "registration-0000001",
  profileSchemaVersion: "1",
  profileAttributes: {
    email: "person@example.test",
    displayName: "Example Person"
  }
});

test("state API exposes only the versioned operation allow-list", () => {
  for (const operation of ["healthCheck", "registerIdentity", "getIdentity", "getIdentityByIdentifier", "updateIdentityProfile", "setIdentityStatus", "createOrganizationRelationship", "listOrganizationRelationships", "setOrganizationRelationshipState", "recordProofingDecision", "listProofingDecisions", "createPrivacyRequest", "getPrivacyRequest", "setPrivacyRequestState", "readAuditHistory"]) {
    assert.equal(validateOperation({ operation }), operation);
  }
  assert.throws(() => validateOperation({ operation: "executeSql" }), error => error.statusCode === 404);
  assert.throws(() => validateOperation({ operation: "registerIdentity", sql: "DROP TABLE identity" }), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
});

test("registration accepts profile and scope only; digest and fingerprints are DII-owned", () => {
  const result = validateRegistration(validRegistration());
  assert.equal(result.tenantId, "tenant-alpha");
  assert.equal(result.clientId, "dii-first-party");
  assert.equal(result.profileAttributes.email, "person@example.test");
  assert.equal(result.profileAttributes.displayName, "Example Person");
});

test("registration rejects caller-supplied digest and fingerprint authority fields", () => {
  const digest = { ...validRegistration(), requestDigest: "a".repeat(64), digestKeyVersion: "registration-v1" };
  assert.throws(() => validateRegistration(digest), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
  const fingerprints = { ...validRegistration(), identifierFingerprints: [{ type: "email", keyVersion: "id-v1", fingerprint: "b".repeat(64) }] };
  assert.throws(() => validateRegistration(fingerprints), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
});

test("profile attributes are strictly allow-listed and never accept credential material", () => {
  const password = validRegistration();
  password.profileAttributes.password = "must-not-enter-DII";
  assert.throws(() => validateRegistration(password), error => error.code === "PROFILE_FIELD_NOT_ALLOWED");
  const mfa = validRegistration();
  mfa.profileAttributes.totpSecret = "must-remain-in-MAS";
  assert.throws(() => validateRegistration(mfa), error => error.code === "PROFILE_FIELD_NOT_ALLOWED");
});

test("registration rejects caller-authored identifier fingerprint arrays", () => {
  const request = { ...validRegistration(), identifierFingerprints: [
    { type: "email", keyVersion: "id-v1", fingerprint: "a".repeat(64) },
    { type: "email", keyVersion: "id-v1", fingerprint: "b".repeat(64) }
  ] };
  assert.throws(() => validateRegistration(request), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
});

test("registration rejects control characters and oversized profile values", () => {
  const control = validRegistration();
  control.profileAttributes.displayName = "Example\u0000Person";
  assert.throws(() => validateRegistration(control), error => error.code === "INVALID_DISPLAY_NAME");
  const tooLong = validRegistration();
  tooLong.profileAttributes.email = "x".repeat(255) + "@example.test";
  assert.throws(() => validateRegistration(tooLong), error => error.code === "INVALID_EMAIL");
});

test("schema migrations enforce tenant RLS, append-only audit, and the MAS/DII ownership split", () => {
  const sql = MIGRATIONS.flatMap(migration => migration.statements).join("\n");
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /FORCE ROW LEVEL SECURITY/);
  assert.match(sql, /current_setting\('app\.tenant_id', true\)/);
  assert.match(sql, /identity audit events are append-only/);
  assert.match(sql, /AS \$dii\$[\s\S]*END;[\s\r\n]*\$dii\$/);
  assert.match(sql, /registration_request_ref/);
  assert.doesNotMatch(sql, /password_hash|totp_secret|refresh_token|session_token/i);
});

test("schema creates audit immutability before installing triggers and grants no audit mutation", () => {
  const statements = MIGRATIONS[0].statements;
  const functionIndex = statements.findIndex(sql => sql.includes("CREATE OR REPLACE FUNCTION identity_state.reject_audit_mutation"));
  const identityTriggerIndex = statements.findIndex(sql => sql.includes("CREATE TRIGGER identity_audit_event_immutable"));
  const controlTriggerIndex = statements.findIndex(sql => sql.includes("CREATE TRIGGER tenant_control_audit_immutable"));
  assert.ok(functionIndex >= 0 && identityTriggerIndex > functionIndex && controlTriggerIndex > functionIndex);
  const grants = statements.filter(sql => sql.includes("GRANT") && sql.includes("identity_audit_event")).join("\n");
  assert.match(grants, /GRANT SELECT, INSERT ON identity_state\.identity_audit_event/);
  assert.doesNotMatch(grants, /UPDATE|DELETE/);
});

test("IAM assumed-role sessions normalize to the stable IAM role ARN", () => {
  assert.equal(
    stableRolePrincipalArn("arn:aws:sts::661406600284:assumed-role/MetaduskDIIProductionRuntimeRole/i-0886162025ac685f4"),
    "arn:aws:iam::661406600284:role/MetaduskDIIProductionRuntimeRole"
  );
  assert.equal(
    stableRolePrincipalArn("arn:aws:iam::661406600284:role/MetaduskDIIProductionRuntimeRole"),
    "arn:aws:iam::661406600284:role/MetaduskDIIProductionRuntimeRole"
  );
  assert.throws(() => stableRolePrincipalArn("arn:aws:iam::661406600284:user/some-user"), error => error.code === "AWS_IAM_ROLE_REQUIRED");
});

test("migration handler isolates the runtime role from schema ownership and RLS bypass", async () => {
  const migration = await readFile(new URL("../src/migrate.mjs", import.meta.url), "utf8");
  assert.match(migration, /NOBYPASSRLS/);
  assert.match(migration, /REVOKE CONNECT, TEMP ON DATABASE/);
  assert.match(migration, /REVOKE ALL ON SCHEMA public FROM PUBLIC/);
  assert.match(migration, /GRANT CONNECT ON DATABASE/);
  assert.doesNotMatch(migration, /SET ROLE dii_state_runtime|GRANT .*dii_state_owner/);
});

test("identifier lookup and profile update are explicit versioned operations", () => {
  assert.equal(validateOperation({
    operation: "getIdentityByIdentifier", tenantId: "tenant-1", clientId: "client-1",
    identifierType: "email", keyVersion: "hmac-v1", fingerprint: "a".repeat(64)
  }), "getIdentityByIdentifier");
  assert.equal(validateOperation({
    operation: "updateIdentityProfile", tenantId: "tenant-1", clientId: "client-1",
    identityId: "8a0d9b37-59d4-4c5b-90c1-6b9d7c9b3e77", expectedVersion: 1,
    profileSchemaVersion: "profile-v1",
    profileAttributes: { email: "person@example.test", displayName: "Person" },
    identifierFingerprints: [{ type: "email", keyVersion: "hmac-v1", fingerprint: "a".repeat(64) }]
  }), "updateIdentityProfile");
  assert.throws(() => validateOperation({
    operation: "getIdentityByIdentifier", tenantId: "tenant-1", clientId: "client-1",
    identifierType: "email", keyVersion: "hmac-v1", fingerprint: "a".repeat(64),
    email: "person@example.test"
  }), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
});

test("registration no longer accepts caller-supplied fingerprint arrays", () => {
  const request = { ...validRegistration(), identifierFingerprints: [{ type: "phone", keyVersion: "v1", fingerprint: "c".repeat(64) }] };
  assert.throws(() => validateRegistration(request), error => error.code === "REQUEST_FIELD_NOT_ALLOWED");
});

