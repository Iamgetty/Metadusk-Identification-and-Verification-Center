import test from "node:test";
import assert from "node:assert/strict";
import { IdentityStateAuthorityService } from "../src/identity-state-authority-service.mjs";

function fakeClient() {
  const calls = [];
  const client = { contractVersion: "1.2.0" };
  for (const name of [
    "registerIdentity", "getIdentity", "getIdentityByIdentifier", "updateIdentityProfile",
    "setIdentityStatus", "createOrganizationRelationship", "listOrganizationRelationships",
    "setOrganizationRelationshipState", "recordProofingDecision", "listProofingDecisions",
    "createPrivacyRequest", "getPrivacyRequest", "setPrivacyRequestState", "readAuditHistory"
  ]) {
    client[name] = async input => {
      calls.push({ name, input });
      return { accepted: true, name };
    };
  }
  return { client, calls };
}

const identityId = "8a0d9b37-59d4-4c5b-90c1-6b9d7c9b3e77";

test("credential-free registration binds tenant/client and forwards only identity attributes", async () => {
  const { client, calls } = fakeClient();
  const service = new IdentityStateAuthorityService({ client, tenantId: "tenant-1", clientId: "client-1" });
  const result = await service.register({
    registrationRequestRef: "registration-123",
    profileSchemaVersion: "profile-v1",
    profileAttributes: { email: "person@example.test", displayName: "Person" }
  });
  assert.equal(result.name, "registerIdentity");
  assert.equal(calls[0].input.tenantId, "tenant-1");
  assert.equal(calls[0].input.clientId, "client-1");
  assert.equal(Object.hasOwn(calls[0].input, "password"), false);
  assert.equal(Object.hasOwn(calls[0].input, "passwordHash"), false);
});

test("registration rejects credential fields and unapproved profile attributes", async () => {
  const { client } = fakeClient();
  const service = new IdentityStateAuthorityService({ client, tenantId: "tenant-1", clientId: "client-1" });
  const input = {
    registrationRequestRef: "registration-123",
    profileSchemaVersion: "profile-v1",
    profileAttributes: { email: "person@example.test", displayName: "Person" }
  };
  await assert.rejects(service.register({ ...input, password: "not-accepted" }), error => error.code === "INVALID_IDENTITY_REGISTRATION_INPUT");
  await assert.rejects(service.register({
    ...input, profileAttributes: { ...input.profileAttributes, passwordHash: "not-accepted" }
  }), error => error.code === "INVALID_IDENTITY_PROFILE_ATTRIBUTES");
});

test("profile update delegates fingerprint derivation to the DII authority", async () => {
  const { client, calls } = fakeClient();
  const service = new IdentityStateAuthorityService({ client, tenantId: "tenant-1", clientId: "client-1" });
  await service.updateProfile({
    identityId, expectedVersion: 2, profileSchemaVersion: "profile-v1",
    profileAttributes: { email: "new@example.test", displayName: "Person" }
  });
  assert.equal(calls[0].name, "updateIdentityProfile");
  assert.equal(calls[0].input.expectedVersion, 2);
  assert.equal(Object.hasOwn(calls[0].input, "identifierFingerprints"), false);
});

test("identifier lookup sends raw email to DII for trusted fingerprint derivation", async () => {
  const { client, calls } = fakeClient();
  const service = new IdentityStateAuthorityService({ client, tenantId: "tenant-1", clientId: "client-1" });
  await service.getByIdentifier({ identifierType: "email", identifierValue: "Person@Example.test" });
  assert.equal(calls[0].name, "getIdentityByIdentifier");
  await assert.rejects(
    service.getByIdentifier({ identifierType: "email", identifierValue: "person@example.test", fingerprint: "d".repeat(64) }),
    error => error.code === "INVALID_IDENTITY_IDENTIFIER"
  );
});

test("facade rejects a mismatched API contract version", () => {
  const { client } = fakeClient();
  client.contractVersion = "1.1.0";
  assert.throws(() => new IdentityStateAuthorityService({ client, tenantId: "tenant-1", clientId: "client-1" }));
});
