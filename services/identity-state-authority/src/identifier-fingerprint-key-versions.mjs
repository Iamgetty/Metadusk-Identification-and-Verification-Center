/** Generate lookup fingerprints for every retained logical identifier-key version. */
export async function createIdentifierFingerprintSet({ provider, message } = {}) {
  if (!provider || typeof provider.retainedVersions !== "function" || typeof provider.generate !== "function" ||
      !(message instanceof Uint8Array) || message.byteLength < 1 || message.byteLength > 4096) {
    throw Object.assign(new TypeError("DII_IDENTIFIER_FINGERPRINT_PROVIDER_INPUT_INVALID"), {
      code: "DII_IDENTIFIER_FINGERPRINT_PROVIDER_INPUT_INVALID"
    });
  }
  const versions = provider.retainedVersions("identifier");
  if (!Array.isArray(versions) || versions.length === 0 || versions.some(version => typeof version !== "string" || version.length === 0)) {
    throw Object.assign(new Error("DII_IDENTIFIER_FINGERPRINT_KEY_VERSIONS_UNAVAILABLE"), {
      code: "DII_IDENTIFIER_FINGERPRINT_KEY_VERSIONS_UNAVAILABLE"
    });
  }
  const results = [];
  for (const version of versions) {
    const generated = await provider.generate({ purpose: "identifier", version, message });
    if (!generated || generated.version !== version || typeof generated.mac !== "string" || !/^[a-f0-9]{64}$/.test(generated.mac)) {
      throw Object.assign(new Error("DII_IDENTIFIER_FINGERPRINT_MAC_RESPONSE_INVALID"), {
        code: "DII_IDENTIFIER_FINGERPRINT_MAC_RESPONSE_INVALID"
      });
    }
    results.push(Object.freeze({ version, fingerprint: generated.mac }));
  }
  return Object.freeze(results);
}
