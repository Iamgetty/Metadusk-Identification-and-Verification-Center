import { createPublicKey, verify } from 'node:crypto';

const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const safeKid = value => typeof value === 'string' && (
  /^[A-Za-z0-9._-]{1,128}$/.test(value) ||
  /^arn:aws(?:-[a-z0-9-]+)?:kms:[a-z0-9-]+:\d{12}:key[/][A-Za-z0-9-]{1,128}$/.test(value)
);
const validPublicJwk = (jwk, kid) => {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
      Object.keys(jwk).some(key => !['kty', 'crv', 'x', 'use', 'alg', 'kid'].includes(key)) ||
      jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' ||
      typeof jwk.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'EdDSA') ||
      (jwk.kid !== undefined && jwk.kid !== kid)) return false;
  const raw = Buffer.from(jwk.x, 'base64url');
  const canonical = raw.length === 32 && raw.toString('base64url') === jwk.x;
  raw.fill(0);
  return canonical;
};

function validateKeyRecord(record) {
  if (!record || !safeKid(record.kid) || !validPublicJwk(record.publicJwk, record.kid)) {
    throw new TypeError('Signing-key provider returned invalid Ed25519 public-key metadata.');
  }
  const publicJwk = { kty: 'OKP', crv: 'Ed25519', x: record.publicJwk.x, use: 'sig', alg: 'EdDSA', kid: record.kid };
  createPublicKey({ key: publicJwk, format: 'jwk' });
  return { kid: record.kid, publicJwk };
}

/**
 * Adapter for a customer-selected KMS/HSM or remote signing service.
 * Provider contract:
 * - getActiveKey() synchronously returns { kid, publicJwk }.
 * - getPublicKeys() synchronously returns public JWK records for active and
 *   still-valid previous keys.
 * - sign({ kid, signingInput }) asynchronously returns an Ed25519 signature
 *   as a 86-character base64url string.
 * - rotate() is optional and returns the new active { kid, publicJwk }.
 * Private key material must never be returned by the provider.
 */
export class ManagedEd25519SigningKeyStore {
  constructor(provider) {
    if (!provider || typeof provider.getActiveKey !== 'function' ||
        typeof provider.getPublicKeys !== 'function' || typeof provider.sign !== 'function') {
      throw new TypeError('Signing-key provider must implement getActiveKey(), getPublicKeys() and sign().');
    }
    if (provider.contractVersion !== SIGNING_KEY_PROVIDER_CONTRACT_VERSION) {
      throw new TypeError('Signing-key provider contractVersion must equal ' + SIGNING_KEY_PROVIDER_CONTRACT_VERSION + '.');
    }
    this.provider = provider;
    this.#records();
    this.#active();
  }

  #records() {
    const records = this.provider.getPublicKeys();
    if (!Array.isArray(records) || records.length < 1 || records.length > 12) {
      throw new TypeError('Signing-key provider must expose between 1 and 12 public keys.');
    }
    const validated = records.map(validateKeyRecord);
    if (new Set(validated.map(key => key.kid)).size !== validated.length) {
      throw new TypeError('Signing-key provider returned duplicate key identifiers.');
    }
    return validated;
  }

  #active() {
    const active = validateKeyRecord(this.provider.getActiveKey());
    const published = this.#records().find(key => key.kid === active.kid);
    if (!published || published.publicJwk.x !== active.publicJwk.x) {
      throw new TypeError('Active signing key must match its published public-key record.');
    }
    return active;
  }

  async signClaims(claims) {
    if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
      throw new TypeError('JWT claims must be an object.');
    }
    const active = this.#active();
    const input = b64({ alg: 'EdDSA', typ: 'JWT', kid: active.kid }) + '.' + b64(claims);
    const signature = await this.provider.sign({ kid: active.kid, signingInput: input });
    if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature)) {
      throw new Error('Signing-key provider returned an invalid Ed25519 signature.');
    }
    const signatureBytes = Buffer.from(signature, 'base64url');
    try {
      const publicKey = createPublicKey({ key: active.publicJwk, format: 'jwk' });
      if (signatureBytes.length !== 64 ||
          signatureBytes.toString('base64url') !== signature ||
          !verify(null, Buffer.from(input), publicKey, signatureBytes)) {
        throw new Error('Signing-key provider returned an invalid Ed25519 signature.');
      }
    } finally {
      signatureBytes.fill(0);
    }
    return input + '.' + signature;
  }

  verifyToken(token) {
    if (typeof token !== 'string' || token.length > 16384) return null;
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some(part => !part || !/^[A-Za-z0-9_-]+$/.test(part) || Buffer.from(part, 'base64url').toString('base64url') !== part)) return null;
    try {
      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      if (!header || header.alg !== 'EdDSA' || header.typ !== 'JWT' ||
          Object.keys(header).some(key => !['alg', 'typ', 'kid'].includes(key))) return null;
      const key = this.#records().find(record => record.kid === header.kid);
      if (!key) return null;
      const publicKey = createPublicKey({ key: key.publicJwk, format: 'jwk' });
      if (!verify(null, Buffer.from(parts[0] + '.' + parts[1]), publicKey,
        Buffer.from(parts[2], 'base64url'))) return null;
      return claims && typeof claims === 'object' && !Array.isArray(claims) ? claims : null;
    } catch {
      return null;
    }
  }

  jwks() {
    return { keys: this.#records().map(({ publicJwk }) => ({ ...publicJwk })) };
  }

  get capabilities() {
    return Object.freeze({
      keyRotation: typeof this.provider.rotate === 'function',
    });
  }

  async rotate() {
    if (typeof this.provider.rotate !== 'function') {
      throw new Error('Signing-key rotation is managed by the configured KMS/HSM provider.');
    }
    const rotated = validateKeyRecord(await this.provider.rotate());
    const published = this.#records().find(key => key.kid === rotated.kid);
    if (!published || published.publicJwk.x !== rotated.publicJwk.x) {
      throw new Error('Rotated signing key does not match its published public-key record.');
    }
    return rotated.kid;
  }

  async healthCheck() {
    if (typeof this.provider.healthCheck !== 'function') return true;
    return (await this.provider.healthCheck()) === true;
  }

  async close() {
    if (typeof this.provider.close === 'function') await this.provider.close();
  }
}

export const SIGNING_KEY_PROVIDER_CONTRACT_VERSION = '1.0.0';
export const signingKeyProviderContract = Object.freeze({
  required: ['getActiveKey', 'getPublicKeys', 'sign'],
  optional: ['rotate', 'healthCheck'],
  algorithm: 'EdDSA',
  curve: 'Ed25519',
});
