import { Buffer } from "node:buffer";
const PREFIX = Buffer.from("DII-MAS-REGISTRATION\0v0.2\0", "ascii");
const FIELDS = Object.freeze([["tenantId",1],["clientId",2],["registrationRequestRef",3],["email",4],["displayName",5]]);
const MAX_CANONICAL_BYTES = 4096;
function invalid(code = "DII_REGISTRATION_CANONICAL_INPUT_INVALID") { return Object.assign(new TypeError(code), { code }); }
function encodeScalarString(value) {
  if (typeof value !== "string") throw invalid();
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) { const next = value.charCodeAt(i + 1); if (!(next >= 0xdc00 && next <= 0xdfff)) throw invalid(); i += 1; }
    else if (unit >= 0xdc00 && unit <= 0xdfff) throw invalid();
  }
  return Buffer.from(value, "utf8");
}
/** Candidate v0.2 framing only. Inputs must already be normalized; no normalization is performed here. */
export function encodeRegistrationRequestV02(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw invalid();
  const allowed = new Set(FIELDS.map(([name]) => name));
  if (Object.keys(input).some(name => !allowed.has(name))) throw invalid();
  const chunks = [PREFIX]; let total = PREFIX.byteLength;
  for (const [name, id] of FIELDS) {
    if (!Object.hasOwn(input, name)) throw invalid();
    const value = encodeScalarString(input[name]); if (value.byteLength === 0) throw invalid();
    const header = Buffer.allocUnsafe(6); header.writeUInt16BE(id, 0); header.writeUInt32BE(value.byteLength, 2);
    total += header.byteLength + value.byteLength;
    if (total > MAX_CANONICAL_BYTES) throw invalid("DII_REGISTRATION_CANONICAL_INPUT_TOO_LARGE");
    chunks.push(header, value);
  }
  return Buffer.concat(chunks, total);
}
