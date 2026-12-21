import { createPublicKey, verify as verifyEd25519, webcrypto } from 'node:crypto';
import { readFile, realpath, stat } from 'node:fs/promises';
import { isIP } from 'node:net';
import { createKmsRestClient } from './aws-kms-signing-provider.mjs';

const PROFILE = Object.freeze({
  clockSkew: Object.freeze({ forward: 5, delay: 60 }),
  maxSignatureAgeSeconds: 60,
  maxSignatureLifetimeSeconds: 60,
  decisionValiditySeconds: 30,
  responseSignatureLifetimeSeconds: 30,
});

function required(env, name) {
  const value = env[name];
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
}

async function readProtectedFile(path, name, { privateKey = false } = {}) {
  const actual = await realpath(path);
  if (actual !== path) throw new Error(name + ' must use its canonical absolute path.');
  const info = await stat(actual);
  if (!info.isFile()) throw new Error(name + ' must be a regular file.');
  if (privateKey && (info.mode & 0o077) !== 0) throw new Error(name + ' must not be accessible by group or other users.');
  return readFile(actual);
}

function certificateIdentity(peerCertificate) {
  if (!peerCertificate || typeof peerCertificate !== 'object') return null;
  return Object.freeze({
    fingerprint256: typeof peerCertificate.fingerprint256 === 'string' ? peerCertificate.fingerprint256.toUpperCase() : null,
    subjectAltName: typeof peerCertificate.subjectaltname === 'string' ? peerCertificate.subjectaltname : null,
    validFrom: typeof peerCertificate.valid_from === 'string' ? Date.parse(peerCertificate.valid_from) : NaN,
    validTo: typeof peerCertificate.valid_to === 'string' ? Date.parse(peerCertificate.valid_to) : NaN,
  });
}

async function parsePublicKey(pem) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('MAS verification key must be Ed25519.');
  return webcrypto.subtle.importKey(
    'spki', key.export({ type: 'spki', format: 'der' }),
    { name: 'Ed25519' }, false, ['verify'],
  );
}

/**
 * Production operator trust provider for the dedicated MAS -> DII authorization
 * listener. It consumes explicit deployment identity and certificate inputs;
 * it never creates certificates, guesses peer identities, or enables the listener.
 */
export async function createDiiMasAuthorizationTrustProvider({ env = process.env, client, fetchImpl = fetch } = {}) {
  const region = required(env, 'AWS_REGION');
  const responseKmsKeyId = required(env, 'IDENTITY_MAS_AUTHORIZATION_RESPONSE_KMS_KEY_ID');
  const responseKeyId = required(env, 'IDENTITY_MAS_AUTHORIZATION_RESPONSE_KEY_ID');
  const masPeerId = required(env, 'IDENTITY_MAS_AUTHORIZATION_MAS_PEER_ID');
  const tenantId = required(env, 'IDENTITY_MAS_AUTHORIZATION_TENANT_ID');
  const masKeyId = required(env, 'IDENTITY_MAS_AUTHORIZATION_MAS_KEY_ID');
  const masSan = required(env, 'IDENTITY_MAS_AUTHORIZATION_MAS_URI_SAN');
  const masFingerprint = required(env, 'IDENTITY_MAS_AUTHORIZATION_MAS_CERT_SHA256').replaceAll(':', '').toUpperCase();
  const expectedAuthority = required(env, 'IDENTITY_MAS_AUTHORIZATION_EXPECTED_AUTHORITY').toLowerCase();
  const serverKeyPath = required(env, 'IDENTITY_MAS_AUTHORIZATION_TLS_KEY_FILE');
  const serverCertPath = required(env, 'IDENTITY_MAS_AUTHORIZATION_TLS_CERT_FILE');
  const clientCaPath = required(env, 'IDENTITY_MAS_AUTHORIZATION_TLS_CLIENT_CA_FILE');
  const masPublicKeyPath = required(env, 'IDENTITY_MAS_AUTHORIZATION_MAS_PUBLIC_KEY_FILE');

  if (!/^[A-F0-9]{64}$/.test(masFingerprint)) throw new TypeError('MAS certificate SHA-256 fingerprint must be 32-byte hexadecimal.');
  if (!/^spiffe:\/\/[a-z0-9.-]+\/[A-Za-z0-9._~/-]+$/.test(masSan)) throw new TypeError('MAS URI SAN must be an exact SPIFFE URI.');
  if (!expectedAuthority || expectedAuthority.includes('/') || expectedAuthority.includes('@')) throw new TypeError('Expected DII authority must be a host[:port] value.');
  const authorityHost = expectedAuthority.startsWith('[') ? expectedAuthority.slice(1, expectedAuthority.indexOf(']')) : expectedAuthority.split(':')[0];
  if (isIP(authorityHost) === 0 && !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(authorityHost)) throw new TypeError('Expected DII authority host is invalid.');

  const [tlsKey, tlsCert, clientCa, masPublicPem] = await Promise.all([
    readProtectedFile(serverKeyPath, 'DII TLS private key', { privateKey: true }),
    readProtectedFile(serverCertPath, 'DII TLS certificate'),
    readProtectedFile(clientCaPath, 'MAS client CA bundle'),
    readProtectedFile(masPublicKeyPath, 'MAS Ed25519 public key'),
  ]);
  const masPublicKey = await parsePublicKey(masPublicPem);
  const kms = client ?? createKmsRestClient({ region, env, fetchImpl });
  const kmsSend = (operation, input) => kms.send({ operation, input });
  const [description, publicResponse, tagResponse] = await Promise.all([
    kmsSend('DescribeKey', { KeyId: responseKmsKeyId }),
    kmsSend('GetPublicKey', { KeyId: responseKmsKeyId }),
    kmsSend('ListResourceTags', { KeyId: responseKmsKeyId }),
  ]);
  const metadata = description?.KeyMetadata;
  const tags = new Map((tagResponse?.Tags ?? []).map(tag => [tag.TagKey, tag.TagValue]));
  if (!metadata || metadata.KeySpec !== 'ECC_NIST_EDWARDS25519' || metadata.KeyUsage !== 'SIGN_VERIFY' ||
      metadata.Enabled !== true || metadata.KeyState !== 'Enabled' ||
      tags.get('Environment') !== 'production' || tags.get('Workload') !== 'DII-MAS-Authorization' ||
      tags.get('Purpose') !== 'MAS authorization RFC9421 response signing' ||
      !(publicResponse?.PublicKey instanceof Uint8Array) && typeof publicResponse?.PublicKey !== 'string') {
    throw new Error('DII MAS response-signing KMS key is not an enabled Ed25519 key.');
  }
  const kmsPublicKey = createPublicKey({
    key: typeof publicResponse.PublicKey === 'string' ? Buffer.from(publicResponse.PublicKey, 'base64') : Buffer.from(publicResponse.PublicKey),
    format: 'der', type: 'spki',
  });
  if (kmsPublicKey.asymmetricKeyType !== 'ed25519') throw new Error('DII response-signing KMS public key is not Ed25519.');

  const tlsOptions = Object.freeze({
    key: tlsKey, cert: tlsCert, ca: clientCa,
    minVersion: 'TLSv1.2', requestCert: true, rejectUnauthorized: true,
  });
  let closed = false;
  const now = () => new Date();
  const provider = {
    tlsOptions,
    clockSkew: PROFILE.clockSkew,
    async authenticateTransport(requestContext) {
      if (closed || requestContext?.transport?.encrypted !== true || requestContext.transport.authorized !== true) {
        throw new Error('Authenticated TLS transport is required.');
      }
      const certificate = certificateIdentity(requestContext.transport.peerCertificate);
      if (!certificate || !Number.isFinite(certificate.validFrom) || !Number.isFinite(certificate.validTo)) {
        throw new Error('MAS peer certificate identity is unavailable.');
      }
      return Object.freeze({
        peerIdentity: Object.freeze({
          id: masPeerId, uriSan: certificate.subjectAltName, fingerprint256: certificate.fingerprint256,
          validFrom: certificate.validFrom, validTo: certificate.validTo,
        }),
        tenantContext: Object.freeze({ tenantId }),
      });
    },
    validatePeerIdentity(peerIdentity, tenantContext) {
      return !closed && peerIdentity?.id === masPeerId &&
        peerIdentity?.uriSan?.split(', ').includes('URI:' + masSan) === true &&
        peerIdentity?.fingerprint256?.replaceAll(':', '').toUpperCase() === masFingerprint &&
        Number.isFinite(peerIdentity.validFrom) && Number.isFinite(peerIdentity.validTo) &&
        peerIdentity.validFrom <= Date.now() && peerIdentity.validTo > Date.now() &&
        tenantContext?.tenantId === tenantId;
    },
    validateRequestTarget(request, tenantContext) {
      return !closed && tenantContext?.tenantId === tenantId &&
        String(request?.headers?.host ?? '').toLowerCase() === expectedAuthority &&
        request?.method === 'POST' && request?.requestTarget === '/v1/mas/authorization/decision';
    },
    resolveTrustedKey({ keyId: requestedKeyId, algorithm, peerIdentity, tenantContext }) {
      if (closed || requestedKeyId !== masKeyId || String(algorithm).toLowerCase() !== 'ed25519' ||
          peerIdentity?.id !== masPeerId || tenantContext?.tenantId !== tenantId) return null;
      return masPublicKey;
    },
    async verifySignature({ signature, signingString, algorithm, keyId: requestedKeyId, peerIdentity, tenantContext }) {
      if (closed || requestedKeyId !== masKeyId || String(algorithm).toLowerCase() !== 'ed25519' ||
          peerIdentity?.id !== masPeerId || tenantContext?.tenantId !== tenantId ||
          !(signature instanceof Uint8Array) ||
          !(signingString instanceof Uint8Array) && typeof signingString !== 'string') return false;
      try {
        return await webcrypto.subtle.verify('Ed25519', masPublicKey, signature, new TextEncoder().encode(signingString));
      } catch { return false; }
    },
    now,
    validateFreshness({ created, expires, now: current }) {
      if (closed || !Number.isSafeInteger(created) || !Number.isSafeInteger(expires) || !(current instanceof Date)) return false;
      const currentSeconds = Math.floor(current.getTime() / 1000);
      return created <= currentSeconds + PROFILE.clockSkew.forward &&
        created >= currentSeconds - PROFILE.maxSignatureAgeSeconds &&
        expires > currentSeconds - PROFILE.clockSkew.delay &&
        expires > created && expires - created <= PROFILE.maxSignatureLifetimeSeconds;
    },
    async resolveResponseSigning() {
      if (closed) throw new Error('DII response signer is closed.');
      const responseCreated = Math.floor(now().getTime() / 1000);
      return Object.freeze({
        keyId: responseKeyId,
        created: responseCreated,
        expiresAfter: PROFILE.responseSignatureLifetimeSeconds,
        signer: async signingString => {
          if (closed || !(signingString instanceof Uint8Array) || signingString.byteLength < 1 || signingString.byteLength > 8192) {
            throw new TypeError('DII response signing input is invalid.');
          }
          const signed = await kmsSend('Sign', {
            KeyId: responseKmsKeyId, Message: Buffer.from(signingString), MessageType: 'RAW', SigningAlgorithm: 'ED25519_SHA_512',
          });
          const signature = typeof signed?.Signature === 'string' ? Buffer.from(signed.Signature, 'base64')
            : signed?.Signature instanceof Uint8Array ? Buffer.from(signed.Signature) : null;
          if (!signature || signature.byteLength !== 64 ||
              !verifyEd25519(null, Buffer.from(signingString), kmsPublicKey, signature)) {
            throw new Error('DII response-signing KMS signature failed local verification.');
          }
          return new Uint8Array(signature);
        },
      });
    },
    createDecisionWindow({ now: decisionNow }) {
      if (closed || !(decisionNow instanceof Date)) throw new Error('DII decision clock is unavailable.');
      const issuedAt = decisionNow.getTime();
      return Object.freeze({ evaluatedAt: new Date(issuedAt).toISOString(), expiresAt: new Date(issuedAt + PROFILE.decisionValiditySeconds * 1000).toISOString() });
    },
    async healthCheck() {
      if (closed) return false;
      const current = await kmsSend('DescribeKey', { KeyId: responseKmsKeyId });
      return current?.KeyMetadata?.Enabled === true && current?.KeyMetadata?.KeyState === 'Enabled';
    },
    async close() {
      if (closed) return;
      closed = true;
      if (typeof kms.destroy === 'function') kms.destroy();
    },
  };
  return Object.freeze(provider);
}
