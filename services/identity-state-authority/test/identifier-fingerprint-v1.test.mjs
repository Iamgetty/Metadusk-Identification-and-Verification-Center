import test from "node:test";
import assert from "node:assert/strict";
import { encodeIdentifierFingerprintV1 } from "../src/identifier-fingerprint-v1.mjs";

const vectors = [
  ["email", "alice@example.com", "4449492d4944454e5449464945522d46494e4745525052494e540076310000010000000874656e616e742d61000200000005656d61696c000300000011616c696365406578616d706c652e636f6d"],
  ["phone", "+14155550100", "4449492d4944454e5449464945522d46494e4745525052494e540076310000010000000874656e616e742d6100020000000570686f6e6500030000000c2b3134313535353530313030"],
  ["government_id", "ID-12345", "4449492d4944454e5449464945522d46494e4745525052494e540076310000010000000874656e616e742d6100020000000d676f7665726e6d656e745f696400030000000849442d3132333435"],
  ["provider_subject", "issuer|subject-001", "4449492d4944454e5449464945522d46494e4745525052494e540076310000010000000874656e616e742d6100020000001070726f76696465725f7375626a6563740003000000126973737565727c7375626a6563742d303031"]
];

test("candidate identifier frames match the language-neutral vectors", () => {
  for (const [identifierType, identifierValue, expectedHex] of vectors) {
    const frame = encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType, identifierValue });
    assert.equal(frame.toString("hex"), expectedHex);
    assert.deepEqual(frame, encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType, identifierValue }));
  }
});

test("tenant and identifier type are bound into the frame", () => {
  const base = encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "email", identifierValue: "alice@example.com" });
  const otherTenant = encodeIdentifierFingerprintV1({ tenantId: "tenant-b", identifierType: "email", identifierValue: "alice@example.com" });
  const otherType = encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "provider_subject", identifierValue: "alice@example.com" });
  assert.notDeepEqual(base, otherTenant);
  assert.notDeepEqual(base, otherType);
});

test("rejects unsupported types, empty or unknown fields, malformed Unicode and oversized frames", () => {
  assert.throws(() => encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "passport", identifierValue: "x" }),
    error => error.code === "DII_IDENTIFIER_FINGERPRINT_TYPE_UNSUPPORTED");
  assert.throws(() => encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "email", identifierValue: "" }));
  assert.throws(() => encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "email", identifierValue: "\\ud800" }));
  assert.throws(() => encodeIdentifierFingerprintV1({ tenantId: "tenant-a", identifierType: "email", identifierValue: "x", unexpected: true }));
  assert.throws(() => encodeIdentifierFingerprintV1({ tenantId: "t".repeat(4096), identifierType: "email", identifierValue: "x" }),
    error => error.code === "DII_IDENTIFIER_FINGERPRINT_INPUT_TOO_LARGE");
});
