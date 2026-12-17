import test from "node:test";
import assert from "node:assert/strict";
import { GenerateMacCommand, VerifyMacCommand } from "@aws-sdk/client-kms";
import { createKmsMacProvider, parseKmsMacKeyring } from "../src/kms-mac.mjs";

const registrationArn = "arn:aws:kms:eu-north-1:661406600284:key/11111111-1111-4111-8111-111111111111";
const identifierArn = "arn:aws:kms:eu-north-1:661406600284:key/22222222-2222-4222-8222-222222222222";
const keyring = {
  registration: { activeVersion: "registration-v1", versions: { "registration-v1": registrationArn } },
  identifier: { activeVersion: "identifier-v1", versions: { "identifier-v1": identifierArn } }
};

test("keyring requires distinct purpose-specific HMAC keys and an active version", () => {
  const parsed = parseKmsMacKeyring(JSON.stringify(keyring));
  assert.equal(parsed.registration.activeVersion, "registration-v1");
  assert.equal(parsed.identifier.activeVersion, "identifier-v1");
  assert.notEqual(parsed.registration.versions["registration-v1"], parsed.identifier.versions["identifier-v1"]);
  assert.throws(() => parseKmsMacKeyring("{"), error => error.code === "DII_KMS_MAC_CONFIGURATION_INVALID");
  assert.throws(() => parseKmsMacKeyring(JSON.stringify({
    ...keyring,
    identifier: { activeVersion: "missing", versions: { "identifier-v1": identifierArn } }
  })), error => error.code === "DII_KMS_MAC_CONFIGURATION_INVALID");
  assert.throws(() => parseKmsMacKeyring(JSON.stringify({
    registration: keyring.registration,
    identifier: { activeVersion: "identifier-v1", versions: { "identifier-v1": registrationArn } }
  })), error => error.code === "DII_KMS_MAC_CONFIGURATION_INVALID");
});

test("generation uses the configured active KMS key and HMAC_SHA_256", async () => {
  let captured;
  const provider = createKmsMacProvider({
    keyring,
    client: { async send(command) {
      assert.ok(command instanceof GenerateMacCommand);
      captured = command.input;
      return { Mac: new Uint8Array(32).fill(7) };
    } }
  });
  const result = await provider.generate({ purpose: "registration", message: Buffer.from("canonical-test-vector") });
  assert.equal(captured.KeyId, registrationArn);
  assert.equal(captured.MacAlgorithm, "HMAC_SHA_256");
  assert.equal(result.version, "registration-v1");
  assert.equal(result.mac, "07".repeat(32));
});

test("verification selects the historical key version and delegates comparison to KMS", async () => {
  let captured;
  const provider = createKmsMacProvider({
    keyring: {
      registration: { activeVersion: "registration-v2", versions: {
        "registration-v1": registrationArn,
        "registration-v2": "arn:aws:kms:eu-north-1:661406600284:key/33333333-3333-4333-8333-333333333333"
      } },
      identifier: keyring.identifier
    },
    client: { async send(command) {
      assert.ok(command instanceof VerifyMacCommand);
      captured = command.input;
      return { MacValid: true };
    } }
  });
  assert.equal(await provider.verify({
    purpose: "registration", version: "registration-v1",
    message: Buffer.from("canonical-test-vector"), mac: "ab".repeat(32)
  }), true);
  assert.equal(captured.KeyId, registrationArn);
  assert.equal(captured.MacAlgorithm, "HMAC_SHA_256");
  assert.equal(Buffer.from(captured.Mac).toString("hex"), "ab".repeat(32));
});

test("verification fails closed for an unknown key version or malformed MAC", async () => {
  const provider = createKmsMacProvider({ keyring, client: { async send() { throw new Error("must not call KMS"); } } });
  await assert.rejects(provider.verify({
    purpose: "registration", version: "unknown", message: Buffer.from("x"), mac: "ab".repeat(32)
  }), error => error.code === "DII_KMS_MAC_KEY_VERSION_UNAVAILABLE");
  await assert.rejects(provider.verify({
    purpose: "registration", version: "registration-v1", message: Buffer.from("x"), mac: "not-a-mac"
  }), error => error.code === "DII_KMS_MAC_INVALID");
});

test("KMS MAC messages are bounded and malformed KMS responses fail closed", async () => {
  const provider = createKmsMacProvider({ keyring, client: { async send() { return { Mac: new Uint8Array(16) }; } } });
  await assert.rejects(provider.generate({ purpose: "identifier", message: Buffer.alloc(4097, 1) }),
    error => error.code === "DII_KMS_MAC_MESSAGE_INVALID");
  await assert.rejects(provider.generate({ purpose: "identifier", message: Buffer.from("x") }),
    error => error.code === "DII_KMS_MAC_RESPONSE_INVALID");
});
