import { normalizeRegistrationRequestV02, normalizeIdentityProfileV02 } from "./registration-normalization-v02.mjs";
import { encodeRegistrationRequestV02 } from "./registration-canonical-v02.mjs";
import { encodeIdentifierFingerprintV1 } from "./identifier-fingerprint-v1.mjs";
import { createIdentifierFingerprintSet } from "./identifier-fingerprint-key-versions.mjs";

function unavailable(code) {
  return Object.assign(new Error(code), { code });
}

export async function deriveEmailFingerprintsV02({ tenantId, email, provider } = {}) {
  if (!provider || typeof provider.activeVersion !== "function" ||
      typeof provider.generate !== "function" || typeof provider.retainedVersions !== "function") {
    throw unavailable("DII_REGISTRATION_CRYPTO_UNAVAILABLE");
  }
  const frame = encodeIdentifierFingerprintV1({
    tenantId,
    identifierType: "email",
    identifierValue: email
  });
  let fingerprints;
  try {
    fingerprints = await createIdentifierFingerprintSet({ provider, message: frame });
  } catch {
    throw unavailable("DII_IDENTIFIER_MAC_UNAVAILABLE");
  }
  if (!fingerprints.some(item => item.version === provider.activeVersion("identifier"))) {
    throw unavailable("DII_IDENTIFIER_MAC_INVALID");
  }
  return Object.freeze(fingerprints.map(item => Object.freeze({
    type: "email", keyVersion: item.version, fingerprint: item.fingerprint
  })));
}

export async function deriveRegistrationRequestMacV02({ input, provider, version } = {}) {
  if (!provider || typeof provider.generate !== "function") throw unavailable("DII_REGISTRATION_CRYPTO_UNAVAILABLE");
  const normalized = normalizeRegistrationRequestV02(input);
  const message = encodeRegistrationRequestV02(normalized);
  let generated;
  try {
    generated = await provider.generate({ purpose: "registration", version, message });
  } catch {
    throw unavailable("DII_REGISTRATION_MAC_UNAVAILABLE");
  }
  if (!generated || (version && generated.version !== version) ||
      typeof generated.version !== "string" || typeof generated.mac !== "string" ||
      !/^[a-f0-9]{64}$/.test(generated.mac)) {
    throw unavailable("DII_REGISTRATION_MAC_INVALID");
  }
  return Object.freeze({ normalized, version: generated.version, mac: generated.mac });
}

/**
 * Derive all registration authority values inside the trusted DII boundary.
 * Only the v0.2 email identifier profile is enabled here; other identifier
 * types remain unavailable until their typed normalization contracts are approved.
 */
export async function deriveRegistrationAuthorityValues({ input, provider } = {}) {
  if (!provider || typeof provider.activeVersion !== "function" || typeof provider.generate !== "function") {
    throw unavailable("DII_REGISTRATION_CRYPTO_UNAVAILABLE");
  }
  const normalized = normalizeRegistrationRequestV02(input);
  const registrationMac = await deriveRegistrationRequestMacV02({ input, provider });
  if (registrationMac.version !== provider.activeVersion("registration")) {
    throw unavailable("DII_REGISTRATION_MAC_INVALID");
  }
  const identifierFingerprints = await deriveEmailFingerprintsV02({
    tenantId: normalized.tenantId,
    email: normalized.email,
    provider
  });
  return Object.freeze({
    normalized,
    requestDigest: registrationMac.mac,
    digestKeyVersion: registrationMac.version,
    identifierFingerprints
  });
}

export function normalizeProfileForAuthorityV02(profile) {
  return normalizeIdentityProfileV02(profile);
}
