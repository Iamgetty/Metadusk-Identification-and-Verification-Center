import test from "node:test";
import assert from "node:assert/strict";
import { deriveRegistrationAuthorityValues } from "../src/registration-authority-v02.mjs";

const input = {
  tenantId: "tenant-alpha",
  clientId: "dii-first-party",
  registrationRequestRef: "registration-0000001",
  email: " Alice@Example.COM ",
  displayName: " Alice Example "
};

test("DII derives request MAC and all retained email fingerprints from normalized values", async () => {
  const calls = [];
  const provider = {
    activeVersion(purpose) { return purpose === "registration" ? "reg-v2" : "id-v2"; },
    retainedVersions() { return ["id-v1", "id-v2"]; },
    async generate({ purpose, version, message }) {
      calls.push({ purpose, version, bytes: Buffer.from(message) });
      return { version: version ?? this.activeVersion(purpose), mac: purpose === "registration" ? "a".repeat(64) : (version === "id-v1" ? "b" : "c").repeat(64) };
    }
  };
  const result = await deriveRegistrationAuthorityValues({ input, provider });
  assert.equal(result.normalized.email, "alice@example.com");
  assert.equal(result.normalized.displayName, "Alice Example");
  assert.equal(result.requestDigest, "a".repeat(64));
  assert.equal(result.digestKeyVersion, "reg-v2");
  assert.deepEqual(result.identifierFingerprints.map(x => x.keyVersion), ["id-v1", "id-v2"]);
  assert.equal(result.identifierFingerprints[1].fingerprint, "c".repeat(64));
  assert.deepEqual(calls.map(x => x.purpose), ["registration", "identifier", "identifier"]);
  assert.ok(Object.isFrozen(result));
});

test("DII does not accept caller-authored digest or fingerprint values", async () => {
  const malicious = { ...input, requestDigest: "d".repeat(64), identifierFingerprints: [{ type: "email", keyVersion: "x", fingerprint: "f".repeat(64) }] };
  const provider = {
    activeVersion: purpose => purpose === "registration" ? "reg-v1" : "id-v1",
    retainedVersions: () => ["id-v1"],
    async generate({ purpose }) { return { version: purpose === "registration" ? "reg-v1" : "id-v1", mac: "a".repeat(64) }; }
  };
  await assert.rejects(deriveRegistrationAuthorityValues({ input: malicious, provider }), /DII_REGISTRATION_V02_INVALID_INPUT/);
});

test("DII fails closed when any retained identifier key version is unavailable", async () => {
  const provider = {
    activeVersion: purpose => purpose === "registration" ? "reg-v1" : "id-v2",
    retainedVersions: () => ["id-v1", "id-v2"],
    async generate({ purpose, version }) {
      if (purpose === "identifier" && version === "id-v2") throw new Error("kms unavailable");
      return { version: purpose === "registration" ? "reg-v1" : version, mac: "a".repeat(64) };
    }
  };
  await assert.rejects(deriveRegistrationAuthorityValues({ input, provider }), error => error.code === "DII_IDENTIFIER_MAC_UNAVAILABLE");
});

test("DII rejects an invalid registration MAC response", async () => {
  const provider = {
    activeVersion: () => "reg-v1",
    retainedVersions: () => ["id-v1"],
    async generate({ purpose, version }) {
      return { version: purpose === "registration" ? "wrong-version" : version, mac: "a".repeat(64) };
    }
  };
  await assert.rejects(deriveRegistrationAuthorityValues({ input, provider }), error => error.code === "DII_REGISTRATION_MAC_INVALID");
});

test("DII can recompute an exact retry under the historical registration key version", async () => {
  const { deriveRegistrationRequestMacV02 } = await import("../src/registration-authority-v02.mjs");
  const provider = {
    async generate({ purpose, version, message }) {
      assert.equal(purpose, "registration");
      assert.equal(version, "reg-v1");
      assert.ok(Buffer.from(message).includes(Buffer.from("alice@example.com")));
      return { version, mac: "d".repeat(64) };
    }
  };
  const result = await deriveRegistrationRequestMacV02({ input, provider, version: "reg-v1" });
  assert.equal(result.version, "reg-v1");
  assert.equal(result.mac, "d".repeat(64));
});

test("DII fails closed when a historical registration key version is unavailable", async () => {
  const { deriveRegistrationRequestMacV02 } = await import("../src/registration-authority-v02.mjs");
  const result = await assert.rejects(
    deriveRegistrationRequestMacV02({
      input,
      provider: { async generate() { throw new Error("key unavailable"); } },
      version: "retired-reg-v0"
    }),
    error => error.code === "DII_REGISTRATION_MAC_UNAVAILABLE"
  );
  assert.equal(result, undefined);
});
