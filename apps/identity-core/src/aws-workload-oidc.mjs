import { createHash, createPrivateKey, createPublicKey, createSign, randomBytes, verify } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';

const SUBJECT = 'metadusk-dii-email-relay';
const AUDIENCE = 'sts.amazonaws.com';
const TOKEN_TTL_SECONDS = 120;
const SHARED_OIDC_PATH = '/aws-email-oidc';
const ACCESS_ISSUER = 'https://lucky-hall-c3f1.cloudflareaccess.com';
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');

function parsePreviousPublicKeys(raw, activeKid) {
  if (raw === undefined || raw === null || raw === '') return [];
  if (typeof raw !== 'string' || raw.length > 16 * 1024) {
    throw new TypeError('Previous AWS workload public keys are invalid.');
  }
  let parsed;
  try { parsed = JSON.parse(raw); } catch {
    throw new TypeError('Previous AWS workload public keys are invalid.');
  }
  if (!Array.isArray(parsed) || parsed.length > 9) {
    throw new TypeError('Previous AWS workload public keys must be a bounded JWK array.');
  }
  const seen = new Set([activeKid]);
  return parsed.map(candidate => {
    const allowed = ['kty', 'crv', 'x', 'y', 'use', 'alg', 'kid'];
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate) ||
        Object.keys(candidate).some(key => !allowed.includes(key)) ||
        candidate.kty !== 'EC' || candidate.crv !== 'P-384' ||
        candidate.alg !== 'ES384' || candidate.use !== 'sig' ||
        typeof candidate.kid !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(candidate.kid) ||
        typeof candidate.x !== 'string' || typeof candidate.y !== 'string' ||
        seen.has(candidate.kid)) {
      throw new TypeError('Previous AWS workload public keys must be unique public ES384 JWKs.');
    }
    let publicKey;
    try { publicKey = createPublicKey({ key: candidate, format: 'jwk' }); } catch {
      throw new TypeError('Previous AWS workload public keys must be valid public ES384 JWKs.');
    }
    if (publicKey.asymmetricKeyType !== 'ec' ||
        publicKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
      throw new TypeError('Previous AWS workload public keys must use ECDSA P-384.');
    }
    seen.add(candidate.kid);
    return Object.freeze({
      kty: 'EC', crv: 'P-384', x: candidate.x, y: candidate.y,
      use: 'sig', alg: 'ES384', kid: candidate.kid,
    });
  });
}

function protectedFile(path, label, { uid = typeof process.getuid === 'function' ? process.getuid() : undefined,
  allowRootReadServiceOwnedKey = false, serviceUid = 1000 } = {}) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.length > 4096 || path.includes(String.fromCharCode(0))) {
    throw new TypeError(label + ' path must be absolute.');
  }
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(descriptor);
    const mode = stat.mode & 0o777;
    const rootServiceKeyRead = uid === 0 && allowRootReadServiceOwnedKey &&
      stat.uid === serviceUid && mode === 0o400;
    if (!stat.isFile() || stat.size < 1 || stat.size > 16 * 1024 ||
        ![0o400, 0o600].includes(mode) ||
        (uid !== undefined && stat.uid !== uid && !rootServiceKeyRead)) {
      throw new TypeError(label + ' must be a bounded, regular owner-only file.');
    }
    return readFileSync(descriptor);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}


export function createAwsWorkloadOidc({
  env = process.env, clock = () => Math.floor(Date.now() / 1000), fetchImpl = globalThis.fetch,
  allowRootReadServiceOwnedKey = false, serviceUid = 1000,
  uid = typeof process.getuid === 'function' ? process.getuid() : undefined,
} = {}) {
  const issuerValue = env.IDENTITY_AWS_WORKLOAD_ISSUER;
  if (typeof issuerValue !== 'string') throw new TypeError('IDENTITY_AWS_WORKLOAD_ISSUER is required.');
  const issuerUrl = new URL(issuerValue);
  if (issuerUrl.protocol !== 'https:' || !issuerUrl.hostname || issuerUrl.username || issuerUrl.password || issuerUrl.search || issuerUrl.hash ||
      issuerUrl.pathname !== SHARED_OIDC_PATH || issuerUrl.href !== issuerUrl.origin + SHARED_OIDC_PATH) throw new TypeError('AWS workload OIDC issuer must be a canonical HTTPS URL with the approved path.');
  const issuer = issuerUrl.href;
  const kmsSignerValue = env.IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL;
  const workloadKmsKeyId = env.IDENTITY_AWS_WORKLOAD_KMS_KEY_ID;
  const workloadKmsKid = env.IDENTITY_AWS_WORKLOAD_KMS_KID;
  let kmsSignerUrl = null;
  let privateKey = null;
  let jwk;
  let kid;
  if (kmsSignerValue) {
    const signerUrl = new URL(kmsSignerValue);
    if (signerUrl.protocol !== 'http:' || signerUrl.hostname !== 'dii-db-egress' ||
        signerUrl.port !== '8443' || signerUrl.pathname !== '/oidc/sign' ||
        signerUrl.username || signerUrl.password || signerUrl.search || signerUrl.hash) {
      throw new TypeError('AWS workload KMS signer must use the fixed internal DII egress proxy.');
    }
    if (typeof workloadKmsKeyId !== 'string' || !/^[0-9a-f-]{36}$/i.test(workloadKmsKeyId) ||
        typeof workloadKmsKid !== 'string' || !/^aws-email-[0-9a-f]{24}$/.test(workloadKmsKid)) {
      throw new TypeError('AWS workload KMS key identifiers are invalid.');
    }
    let parsed;
    try { parsed = JSON.parse(env.IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON ?? ''); }
    catch { throw new TypeError('AWS workload public JWKS is invalid.'); }
    const candidate = parsed?.keys?.[0];
    if (!Array.isArray(parsed?.keys) || parsed.keys.length !== 1 || !candidate ||
        Object.keys(candidate).some(key => !['kty', 'crv', 'x', 'y', 'use', 'alg', 'kid'].includes(key)) ||
        candidate.kty !== 'EC' || candidate.crv !== 'P-384' || candidate.alg !== 'ES384' ||
        candidate.use !== 'sig' || candidate.kid !== workloadKmsKid ||
        typeof candidate.x !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(candidate.x) ||
        typeof candidate.y !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(candidate.y)) {
      throw new TypeError('AWS workload public JWKS must contain the matching public-only ES384 key.');
    }
    let publicKey;
    try { publicKey = createPublicKey({ key: candidate, format: 'jwk' }); }
    catch { throw new TypeError('AWS workload public JWK is invalid.'); }
    if (publicKey.asymmetricKeyType !== 'ec' || publicKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
      throw new TypeError('AWS workload public key must use ECDSA P-384.');
    }
    const derivedKid = 'aws-email-' + createHash('sha256')
      .update(Buffer.from(candidate.x, 'base64url')).update(Buffer.from(candidate.y, 'base64url'))
      .digest('hex').slice(0, 24);
    if (derivedKid !== candidate.kid) throw new TypeError('AWS workload public key identifier does not match its coordinates.');
    jwk = Object.freeze({ kty: 'EC', crv: 'P-384', x: candidate.x, y: candidate.y, use: 'sig', alg: 'ES384', kid: candidate.kid });
    kid = candidate.kid;
    kmsSignerUrl = signerUrl.href;
  } else {
    const privateBytes = protectedFile(env.IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE, 'AWS workload signing key', {
      uid, allowRootReadServiceOwnedKey, serviceUid,
    });
    try { privateKey = createPrivateKey(privateBytes); }
    finally { privateBytes.fill(0); }
    if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
      throw new TypeError('AWS workload signing key must use ECDSA P-384.');
    }
    const publicKey = createPublicKey(privateKey).export({ format: 'jwk' });
    kid = 'aws-email-' + createHash('sha256')
      .update(Buffer.from(publicKey.x, 'base64url')).update(Buffer.from(publicKey.y, 'base64url'))
      .digest('hex').slice(0, 24);
    jwk = Object.freeze({
      kty: 'EC', crv: 'P-384', x: publicKey.x, y: publicKey.y,
      use: 'sig', alg: 'ES384', kid,
    });
  }
  const accessAudience = env.IDENTITY_AWS_WORKLOAD_ACCESS_AUD;
  if (typeof accessAudience !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(accessAudience)) {
    throw new TypeError('IDENTITY_AWS_WORKLOAD_ACCESS_AUD is required.');
  }
  const tokenEndpoint = env.IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT;
  const tokenUrl = new URL(tokenEndpoint);
  if (tokenUrl.protocol !== 'https:' || !tokenUrl.hostname || tokenUrl.username || tokenUrl.password || tokenUrl.pathname !== SHARED_OIDC_PATH + '/token' || tokenUrl.search || tokenUrl.hash) {
    throw new TypeError('AWS workload token endpoint must be a canonical HTTPS URL with the approved path.');
  }

  const previousPublicKeys = parsePreviousPublicKeys(env.IDENTITY_AWS_WORKLOAD_PREVIOUS_PUBLIC_KEYS_JSON, kid);
  const basePath = issuerUrl.pathname.replace(/\/$/, '');
  const discoveryPath = basePath + '/.well-known/openid-configuration';
  const jwksPath = basePath + '/jwks';
  const tokenPath = basePath + '/token';

  let cachedAccessKeys = new Map();
  let accessKeysFetchedAt = 0;
  let accessKeysRefresh;
  const ACCESS_KEYS_URL = env.IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL || ACCESS_ISSUER + '/cdn-cgi/access/certs';
  if (ACCESS_KEYS_URL !== ACCESS_ISSUER + '/cdn-cgi/access/certs' &&
      ACCESS_KEYS_URL !== 'http://dii-email-egress:8080/access/certs') {
    throw new TypeError('AWS workload Access key URL must use the fixed Cloudflare Access endpoint or internal DII egress proxy.');
  }
  const ACCESS_KEYS_TTL_SECONDS = 300;
  const ACCESS_KEYS_REFRESH_MIN_INTERVAL_SECONDS = 30;

  async function loadAccessKeys(force = false) {
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 1) throw new Error('Cloudflare Access key lookup clock is invalid.');
    if (!force && cachedAccessKeys.size && now - accessKeysFetchedAt < ACCESS_KEYS_TTL_SECONDS) {
      return cachedAccessKeys;
    }
    if (force && cachedAccessKeys.size &&
        now - accessKeysFetchedAt < ACCESS_KEYS_REFRESH_MIN_INTERVAL_SECONDS) {
      return cachedAccessKeys;
    }
    if (accessKeysRefresh) return accessKeysRefresh;
    accessKeysRefresh = (async () => {
      let response;
      try {
        response = await fetchImpl(ACCESS_KEYS_URL, {
          method: 'GET',
          headers: { accept: 'application/json' },
          redirect: 'error',
          signal: AbortSignal.timeout(5000),
        });
      } catch {
        throw Object.assign(new Error('Cloudflare Access signing keys are unavailable.'), {
          code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
        });
      }
      if (!response.ok) throw Object.assign(new Error('Cloudflare Access signing keys are unavailable.'), {
        code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
      });
      let body;
      try { body = await response.text(); }
      catch {
        throw Object.assign(new Error('Cloudflare Access signing-key response could not be read.'), {
          code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
        });
      }
      if (body.length > 65536) throw Object.assign(new Error('Cloudflare Access signing-key response is too large.'), {
        code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
      });
      let parsed;
      try { parsed = JSON.parse(body); }
      catch {
        throw Object.assign(new Error('Cloudflare Access signing-key response is invalid.'), {
          code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
        });
      }
      if (!parsed || !Array.isArray(parsed.keys) || parsed.keys.length < 1 || parsed.keys.length > 16) {
        throw Object.assign(new Error('Cloudflare Access signing-key set is invalid.'), {
          code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
        });
      }
      const next = new Map();
      for (const key of parsed.keys) {
        if (!key || key.kty !== 'RSA' || key.alg !== 'RS256' || key.use !== 'sig' ||
            typeof key.kid !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(key.kid) ||
            typeof key.n !== 'string' || typeof key.e !== 'string' || next.has(key.kid)) continue;
        try {
          const publicKey = createPublicKey({ key, format: 'jwk' });
          if (publicKey.asymmetricKeyType !== 'rsa' ||
              !Number.isInteger(publicKey.asymmetricKeyDetails?.modulusLength) ||
              publicKey.asymmetricKeyDetails.modulusLength < 2048 ||
              publicKey.asymmetricKeyDetails.modulusLength > 4096) continue;
          next.set(key.kid, publicKey);
        } catch { /* Ignore malformed or unsupported public keys. */ }
      }
      if (!next.size) throw Object.assign(new Error('Cloudflare Access signing-key set contains no supported keys.'), {
        code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
      });
      cachedAccessKeys = next;
      accessKeysFetchedAt = now;
      return cachedAccessKeys;
    })();
    try { return await accessKeysRefresh; }
    finally { accessKeysRefresh = undefined; }
  }

  async function validateAccessAssertion(assertion) {
    if (typeof assertion !== 'string' || assertion.length > 8192) return false;
    const parts = assertion.split('.');
    if (parts.length !== 3 || parts.some(part => !/^[A-Za-z0-9_-]+$/.test(part))) return false;
    if (parts.some(part => Buffer.from(part, 'base64url').toString('base64url') !== part)) return false;
    let header;
    let claims;
    try {
      header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(parts[0], 'base64url')));
      claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(parts[1], 'base64url')));
    } catch { return false; }
    if (!header || header.alg !== 'RS256' || header.typ !== 'JWT' ||
        Object.keys(header).some(key => !['alg', 'typ', 'kid'].includes(key)) ||
        typeof header.kid !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(header.kid) ||
        !claims || typeof claims !== 'object' || Array.isArray(claims) ||
        typeof claims.sub !== 'string' || claims.sub.length < 1 || claims.sub.length > 512) return false;
    const now = clock();
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!Number.isSafeInteger(now) || now < 1 || claims.iss !== ACCESS_ISSUER ||
        audiences.length < 1 || audiences.length > 8 ||
        audiences.some(audience => typeof audience !== 'string' || audience.length < 1 || audience.length > 512) ||
        !audiences.includes(accessAudience) ||
        !Number.isSafeInteger(claims.iat) || claims.iat > now + 60 ||
        !Number.isSafeInteger(claims.exp) || claims.exp <= now || claims.exp <= claims.iat ||
        (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > now))) return false;

    let keys = await loadAccessKeys();
    let publicKey = keys.get(header.kid);
    if (!publicKey && keys.size) {
      keys = await loadAccessKeys(true);
      publicKey = keys.get(header.kid);
    }
    if (!publicKey) return false;
    const signature = Buffer.from(parts[2], 'base64url');
    try {
      const expectedLength = publicKey.asymmetricKeyDetails?.modulusLength / 8;
      if (!Number.isInteger(expectedLength) || signature.length !== expectedLength ||
          signature.toString('base64url') !== parts[2]) return false;
      return verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), publicKey, signature);
    } catch { return false; }
    finally { signature.fill(0); }
  }

  async function signClaims(claims) {
    const input = b64({ alg: 'ES384', typ: 'JWT', kid }) + '.' + b64(claims);
    if (kmsSignerUrl) {
      let response;
      try {
        response = await fetchImpl(kmsSignerUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ signingInput: input }),
          signal: AbortSignal.timeout(5000),
          redirect: 'error',
        });
      } catch {
        throw Object.assign(new Error('AWS workload KMS signing proxy is unavailable.'), { code: 'KMS_SIGNER_UNAVAILABLE', status: 503 });
      }
      if (!response.ok) throw Object.assign(new Error('AWS workload KMS signing failed.'), { code: 'KMS_SIGNER_UNAVAILABLE', status: 503 });
      let result;
      try { result = await response.json(); } catch {
        throw Object.assign(new Error('AWS workload KMS signing response is invalid.'), { code: 'KMS_SIGNER_UNAVAILABLE', status: 503 });
      }
      if (!result || typeof result.signature !== 'string' || !/^[A-Za-z0-9_-]{128}$/.test(result.signature) ||
          Buffer.from(result.signature, 'base64url').length !== 96) {
        throw Object.assign(new Error('AWS workload KMS signature has an invalid format.'), { code: 'KMS_SIGNER_UNAVAILABLE', status: 503 });
      }
      return input + '.' + result.signature;
    }
    const signer = createSign('SHA384');
    signer.update(input);
    signer.end();
    const signature = signer.sign({ key: privateKey, dsaEncoding: 'ieee-p1363' });
    try {
      if (signature.length !== 96) throw new Error('AWS workload JWT signature has an invalid length.');
      return input + '.' + signature.toString('base64url');
    } finally { signature.fill(0); }
  }

  return Object.freeze({
    issuer, discoveryPath, jwksPath, tokenPath,
    metadata() {
      return {
        issuer,
        jwks_uri: issuer + '/jwks',
        claims_supported: ['aud', 'iat', 'iss', 'sub'],
        response_types_supported: ['id_token'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['ES384'],
      };
    },
    jwks() { return { keys: [{ ...jwk }, ...previousPublicKeys.map(key => ({ ...key }))] }; },
    signRelayAssertion(purpose, bodySha256 = null) {
      if (!['email_verification', 'password_reset', 'email_provider_check', 'aws_sts_check'].includes(purpose)) {
        throw new TypeError('Unsupported DII email relay purpose.');
      }
      const sendsEmail = purpose === 'email_verification' || purpose === 'password_reset';
      if (sendsEmail && (typeof bodySha256 !== 'string' || !/^[a-f0-9]{64}$/.test(bodySha256))) {
        throw new TypeError('Email relay assertions must bind the exact request-body SHA-256 digest.');
      }
      if (!sendsEmail && bodySha256 !== null) throw new TypeError('Only email-send assertions may include a request-body digest.');
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) throw new Error('AWS workload token clock is invalid.');
      return signClaims({
        iss: issuer, sub: 'metadusk-dii-identity', aud: 'metadusk-dii-email-relay',
        purpose, iat: now, exp: now + 60,
        ...(sendsEmail ? { body_sha256: bodySha256 } : {}),
        jti: randomBytes(24).toString('base64url'),
      });
    },
    issueIdentityKmsToken() {
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) throw new Error('AWS workload token clock is invalid.');
      return signClaims({
        iss: issuer, sub: 'metadusk-dii-identity', aud: AUDIENCE,
        iat: now, exp: now + TOKEN_TTL_SECONDS,
        jti: randomBytes(24).toString('base64url'),
      });
    },
    issueIdentityKmsToken() {
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) throw new Error('AWS workload token clock is invalid.');
      return signClaims({
        iss: issuer, sub: 'metadusk-dii-identity', aud: AUDIENCE,
        iat: now, exp: now + TOKEN_TTL_SECONDS,
        jti: randomBytes(24).toString('base64url'),
      });
    },
    async issueToken(accessAssertion) {
      if (!await validateAccessAssertion(accessAssertion)) {
        throw Object.assign(new Error('Cloudflare Access workload authentication failed.'), { code: 'INVALID_CLIENT', status: 401 });
      }
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) throw new Error('AWS workload token clock is invalid.');
      return {
        id_token: await signClaims({
          iss: issuer, sub: SUBJECT, aud: AUDIENCE,
          iat: now, exp: now + TOKEN_TTL_SECONDS,
          jti: randomBytes(24).toString('base64url'),
        }),
        expires_in: TOKEN_TTL_SECONDS,
      };
    },
    async healthCheck() {
      try {
        await loadAccessKeys();
        if (kmsSignerUrl) {
          const healthUrl = kmsSignerUrl.replace(/\\/oidc\\/sign$/, '/oidc/health');
          const response = await fetchImpl(healthUrl, { method: 'GET', signal: AbortSignal.timeout(5000), redirect: 'error' });
          if (!response.ok) return false;
          const result = await response.json();
          if (result?.ok !== true || result?.key_id !== workloadKmsKeyId || result?.kid !== kid) return false;
        }
        return true;
      } catch { return false; }
    },
  });
}
