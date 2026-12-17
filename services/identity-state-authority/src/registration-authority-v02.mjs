import { normalizeRegistrationRequestV02 } from "./registration-normalization-v02.mjs";
import { encodeRegistrationRequestV02 } from "./registration-canonical-v02.mjs";
import { encodeIdentifierFingerprintV1 } from "./identifier-fingerprint-v1.mjs";
import { createIdentifierFingerprintSet } from "./identifier-fingerprint-key-versions.mjs";

function unavailable(code) {
  return Object.assign(new Error(code), { code });
}

/**
 * Derive all registration authority values inside the trusted DII boundary.
 * Only the v0.2 email identifier profile is enabled here; other identifier
 * types remain unavailable until their typed normalization contracts are approved.
 */
export async function deriveRegistrationAuthorityValues({ input, provider } = {}) {
  if (!provider || typeof provider.activeVersion !== "function" ||
      typeof provider.generate !== "function" || typeof provider.retainedVersions !== "function") {
    throw unavailable("DII_REGISTRATION_CRYPTO_UNAVAILABLE");
  }
  const normalized = normalizeRegistrationRequestV02(input);
  const registrationFrame = encodeRegistrationRequestV02(normalized);
  const registrationMac = await provider.generate({
    purpose: "registration",
    message: registrationFrame
  });
  if (!registrationMac || registrationMac.version !== provider.activeVersion("registration") ||
      typeof registrationMac.mac !== "string" || !/^[a-f0-9]{64}$/.test(registrationMac.mac)) {
    throw unavailable("DII_REGISTRATION_MAC_INVALID");
  }

  const identifierFrame = encodeIdentifierFingerprintV1({
    tenantId: normalized.tenantId,
    identifierType: "email",
    identifierValue: normalized.email
  });
  const emailFingerprints = await createIdentifierFingerprintSet({
    provider,
    message: identifierFrame
  });
  if (!emailFingerprints.some(item => item.version === provider.activeVersion("identifier"))) {
    throw unavailable("DII_IDENTIFIER_MAC_INVALID");
  }

  return Object.freeze({
    normalized,
    requestDigest: registrationMac.mac,
    digestKeyVersion: registrationMac.version,
    identifierFingerprints: Object.freeze(emailFingerprints.map(item => Object.freeze({
      type: "email",
      keyVersion: item.version,
      fingerprint: item.fingerprint
    })))
  });
}
