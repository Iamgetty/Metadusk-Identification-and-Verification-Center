import test from "node:test";
import assert from "node:assert/strict";
import { createMasIdentityRegistrationHandler } from "../src/mas-identity-registration-handler.mjs";

function client() {
  const calls = [];
  const value = { contractVersion: "1.2.0" };
  for (const name of [
    "registerIdentity", "getIdentity", "getIdentityByIdentifier", "updateIdentityProfile",
    "setIdentityStatus", "createOrganizationRelationship", "listOrganizationRelationships",
    "setOrganizationRelationshipState", "recordProofingDecision", "listProofingDecisions",
    "createPrivacyRequest", "getPrivacyRequest", "setPrivacyRequestState", "readAuditHistory"
  ]) value[name] = async input => {
    calls.push({ name, input });
    return { outcome: "created", identityId: "8a0d9b37-59d4-4c5b-90c1-6b9d7c9b3e77" };
  };
  return { value, calls };
}

const body = {
  registrationRequestRef: "mas-registration-123",
  requestDigest: "b".repeat(64),
  digestKeyVersion: "mac-v1",
  profileSchemaVersion: "profile-v1",
  profileAttributes: { email: "person@example.test", displayName: "Person" },
  identifierFingerprints: [{ type: "email", keyVersion: "hmac-v1", fingerprint: "a".repeat(64) }]
};

test("MAS registration is processed only after a trusted verifier returns tenant/client context", async () => {
  const { value, calls } = client();
  let verified = false;
  const handler = createMasIdentityRegistrationHandler({
    verifyRequest: async () => {
      verified = true;
      return { authenticated: true, tenantId: "tenant-1", clientId: "client-1", body };
    },
    stateAuthorityClient: value
  });
  const result = await handler({ raw: "signed-request" });
  assert.equal(result.outcome, "created");
  assert.equal(verified, true);
  assert.equal(calls[0].input.tenantId, "tenant-1");
  assert.equal(calls[0].input.clientId, "client-1");
});

test("MAS registration fails closed when request verification fails", async () => {
  const { value, calls } = client();
  const handler = createMasIdentityRegistrationHandler({
    verifyRequest: async () => ({ authenticated: false }),
    stateAuthorityClient: value
  });
  await assert.rejects(handler({ raw: "invalid-request" }), error => error.statusCode === 401);
  assert.equal(calls.length, 0);
});

test("MAS registration rejects password-bearing identity payloads", async () => {
  const { value, calls } = client();
  const handler = createMasIdentityRegistrationHandler({
    verifyRequest: async () => ({
      authenticated: true, tenantId: "tenant-1", clientId: "client-1",
      body: { ...body, password: "must-not-cross-to-dii" }
    }),
    stateAuthorityClient: value
  });
  await assert.rejects(handler({}), error => error.code === "INVALID_IDENTITY_REGISTRATION_INPUT");
  assert.equal(calls.length, 0);
});
