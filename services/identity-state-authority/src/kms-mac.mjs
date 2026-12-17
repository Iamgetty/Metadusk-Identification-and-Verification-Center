import {
  GenerateMacCommand,
  VerifyMacCommand
} from "@aws-sdk/client-kms";

const PURPOSES = new Set(["registration", "identifier"]);
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const KEY_ARN = /^arn:aws:kms:eu-north-1:\d{12}:key\/[0-9a-f-]{36}$/i;
const MAX_MESSAGE_BYTES = 4096;

function configurationError() {
  return Object.assign(new Error("DII_KMS_MAC_CONFIGURATION_INVALID"), {
    code: "DII_KMS_MAC_CONFIGURATION_INVALID"
  });
}

function validateKeyring(keyring) {
  if (!keyring || typeof keyring !== "object" || Array.isArray(keyring) ||
      Object.keys(keyring).some(purpose => !PURPOSES.has(purpose)) ||
      [...PURPOSES].some(purpose => !Object.hasOwn(keyring, purpose))) {
    throw configurationError();
  }

  const normalized = {};
  const assignedKeyArns = new Set();
  for (const purpose of PURPOSES) {
    const entry = keyring[purpose];
    if (!entry || typeof entry !== "object" || Array.isArray(entry) ||
        typeof entry.activeVersion !== "string" || !VERSION.test(entry.activeVersion) ||
        !entry.versions || typeof entry.versions !== "object" || Array.isArray(entry.versions) ||
        Object.keys(entry.versions).length < 1) {
      throw configurationError();
    }

    const versions = {};
    for (const [version, keyArn] of Object.entries(entry.versions)) {
      if (!VERSION.test(version) || typeof keyArn !== "string" || !KEY_ARN.test(keyArn)) {
        throw configurationError();
      }
      if (assignedKeyArns.has(keyArn)) throw configurationError();
      assignedKeyArns.add(keyArn);
      versions[version] = keyArn;
    }
    if (!Object.hasOwn(versions, entry.activeVersion)) throw configurationError();
    normalized[purpose] = Object.freeze({
      activeVersion: entry.activeVersion,
      versions: Object.freeze(versions)
    });
  }
  return Object.freeze(normalized);
}

export function parseKmsMacKeyring(value) {
  if (typeof value !== "string" || value.length < 2 || value.length > 16384) {
    throw configurationError();
  }
  let parsed;
  try { parsed = JSON.parse(value); }
  catch { throw configurationError(); }
  return validateKeyring(parsed);
}

function bytes(message) {
  if (!(message instanceof Uint8Array) || message.byteLength < 1 ||
      message.byteLength > MAX_MESSAGE_BYTES) {
    throw Object.assign(new TypeError("DII_KMS_MAC_MESSAGE_INVALID"), {
      code: "DII_KMS_MAC_MESSAGE_INVALID"
    });
  }
  return message;
}

export function createKmsMacProvider({ client, keyring } = {}) {
  if (!client || typeof client.send !== "function") throw configurationError();
  const keys = validateKeyring(keyring);

  function resolveKey(purpose, version) {
    if (!PURPOSES.has(purpose)) throw configurationError();
    const entry = keys[purpose];
    const selectedVersion = version ?? entry.activeVersion;
    const keyId = entry.versions[selectedVersion];
    if (!keyId) {
      throw Object.assign(new Error("DII_KMS_MAC_KEY_VERSION_UNAVAILABLE"), {
        code: "DII_KMS_MAC_KEY_VERSION_UNAVAILABLE"
      });
    }
    return { version: selectedVersion, keyId };
  }

  return Object.freeze({
    activeVersion(purpose) {
      if (!PURPOSES.has(purpose)) throw configurationError();
      return keys[purpose].activeVersion;
    },

    retainedVersions(purpose) {
      if (!PURPOSES.has(purpose)) throw configurationError();
      return Object.freeze(Object.keys(keys[purpose].versions).sort());
    },

    async generate({ purpose, version: requestedVersion, message }) {
      const payload = bytes(message);
      const { version, keyId } = resolveKey(purpose, requestedVersion);
      const result = await client.send(new GenerateMacCommand({
        KeyId: keyId,
        Message: payload,
        MacAlgorithm: "HMAC_SHA_256"
      }));
      if (!(result.Mac instanceof Uint8Array) || result.Mac.byteLength !== 32) {
        throw Object.assign(new Error("DII_KMS_MAC_RESPONSE_INVALID"), {
          code: "DII_KMS_MAC_RESPONSE_INVALID"
        });
      }
      return Object.freeze({ version, mac: Buffer.from(result.Mac).toString("hex") });
    },

    async verify({ purpose, version, message, mac }) {
      const payload = bytes(message);
      if (typeof mac !== "string" || !/^[a-f0-9]{64}$/.test(mac)) {
        throw Object.assign(new TypeError("DII_KMS_MAC_INVALID"), {
          code: "DII_KMS_MAC_INVALID"
        });
      }
      const resolved = resolveKey(purpose, version);
      const result = await client.send(new VerifyMacCommand({
        KeyId: resolved.keyId,
        Message: payload,
        Mac: Buffer.from(mac, "hex"),
        MacAlgorithm: "HMAC_SHA_256"
      }));
      if (typeof result.MacValid !== "boolean") {
        throw Object.assign(new Error("DII_KMS_MAC_RESPONSE_INVALID"), {
          code: "DII_KMS_MAC_RESPONSE_INVALID"
        });
      }
      return result.MacValid;
    }
  });
}
