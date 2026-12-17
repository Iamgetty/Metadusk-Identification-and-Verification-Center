import { Buffer } from "node:buffer";

const PREFIX = Buffer.from("DII-IDENTIFIER-FINGERPRINT\\0v1\\0", "ascii");
const IDENTIFIER_TYPES = new Set(["email", "phone", "government_id", "provider_subject"]);
const FIELDS = Object.freeze([["tenantId", 1], ["identifierType", 2], ["identifierValue", 3]]);
const MAX_CANONICAL_BYTES = 4096;

function invalid(code = "DII_IDENTIFIER_FINGERPRINT_INPUT_INVALID") {
  return Object.assign(new TypeError(code), { code });
}

function encodeScalarString(value) {
  if (typeof value !== "string" || value.length === 0) throw invalid();
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw invalid();
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw invalid();
    }
  }
  return Buffer.from(value, "utf8");
}

/**
 * Candidate v1 framing only. All values must already be normalized by the
 * caller's separately approved, versioned identity contract.
 */
export function encodeIdentifierFingerprintV1(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw invalid();
  const allowed = new Set(["tenantId", "identifierType", "identifierValue"]);
  if (Object.keys(input).some(name => !allowed.has(name))) throw invalid();
  if (!Object.hasOwn(input, "tenantId") || !Object.hasOwn(input, "identifierType") ||
      !Object.hasOwn(input, "identifierValue")) throw invalid();
  if (typeof input.identifierType !== "string" || !IDENTIFIER_TYPES.has(input.identifierType)) {
    throw invalid("DII_IDENTIFIER_FINGERPRINT_TYPE_UNSUPPORTED");
  }

  const chunks = [PREFIX];
  let total = PREFIX.byteLength;
  for (const [name, id] of FIELDS) {
    const value = encodeScalarString(input[name]);
    const header = Buffer.allocUnsafe(6);
    header.writeUInt16BE(id, 0);
    header.writeUInt32BE(value.byteLength, 2);
    total += header.byteLength + value.byteLength;
    if (total > MAX_CANONICAL_BYTES) {
      throw invalid("DII_IDENTIFIER_FINGERPRINT_INPUT_TOO_LARGE");
    }
    chunks.push(header, value);
  }
  return Buffer.concat(chunks, total);
}
