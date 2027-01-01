import { readFile } from 'node:fs/promises';
import { createPrivateKey, createPublicKey, verify as verifyEd25519, X509Certificate } from 'node:crypto';
import { createKmsRestClient } from '../../src/aws-kms-signing-provider.mjs';

const MAS_IDENTITY = 'spiffe://metadusk/mas/production';
const RESPONSE_KMS_KEY_ID = '08ba7bb6-7279-44b0-83d3-2c90d479c9ca';
const RESPONSE_SIGNING_KEY_ID = 'dii-mas-response-ed25519-v1';
const MAS_REQUEST_KEY_ID = 'mas-dii-request-ed25519-v1';
const KMS_REGION = 'eu-north-1';

function required(env, name) {
  const value = env[name];
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(name + ' is required by the MAS-DII production trust provider.');
  }
  return value;
}
function positiveInteger(env, name, allowZero = false) {
  const value = required(env, name);
  if (!/^(0|[1-9][0-9]{0,5})$/.test(value)) throw new TypeError(name + ' must be an explicit bounded integer.');
  const parsed = Number(value);
  if (allowZero ? parsed < 0 : parsed <= 0) throw new TypeError(name + ' is outside its permitted range.');
  return parsed;
}
function normalizeFingerprint(value) {
  return value.replaceAll(':', '').toUpperCase();
}
function fingerprint(value) {
  return normalizeFingerprint(value);
}
function loadFreshness(env) {
  const maxAgeSeconds = positiveInteger(env, 'DII_MAS_REQUEST_MAX_AGE_SECONDS');
  const maxFutureSkewSeconds = positiveInteger(env, 'DII_MAS_REQUEST_FUTURE_SKEW_SECONDS', true);
  const responseValiditySeconds = positiveInteger(env, 'DII_MAS_RESPONSE_SIGNATURE_VALIDITY_SECONDS');
  const decisionValiditySeconds = positiveInteger(env, 'DII_MAS_DECISION_VALIDITY_SECONDS');
  if (maxAgeSeconds > 300 || maxFutureSkewSeconds > 30 ||
      responseValiditySeconds > 300 || decisionValiditySeconds > 300) {
    throw new TypeError('MAS-DII freshness and decision windows exceed the hard safety bounds.');
  }
  return Object.freeze({ maxAgeSeconds, maxFutureSkewSeconds, responseValiditySeconds, decisionValiditySeconds });
}
async function loadTls(env) {
  const [key, cert, ca] = await Promise.all([
    readFile(required(env, 'DII_MAS_TLS_PRIVATE_KEY_FILE'), 'utf8'),
    readFile(required(env, 'DII_MAS_TLS_CERTIFICATE_FILE'), 'utf8'),
    readFile(required(env, 'DII_MAS_TLS_CLIENT_CA_FILE'), 'utf8'),
  ]);
  const certificate = new X509Certificate(cert);
  const privatePublicKey = createPublicKey(createPrivateKey(key));
  if (privatePublicKey.export({ type: 'spki', format: 'der' }).compare(
      certificate.publicKey.export({ type: 'spki', format: 'der' })) !== 0) {
    throw new Error('DII mTLS private key does not match its server certificate.');
  }
  if (!certificate.subjectAltName?.includes('IP Address:10.80.1.64') ||
      !certificate.subjectAltName?.includes('URI:spiffe://metadusk/dii/production') ||
      Date.parse(certificate.validTo) <= Date.now()) {
    throw new Error('DII mTLS server certificate does not match the approved production identity or is expired.');
  }
  return Object.freeze({ key, cert, ca, certificate });
}
async function createShared({ env, kmsClient }) {
  if (required(env, 'AWS_REGION') !== KMS_REGION) throw new Error('DII MAS signing is restricted to eu-north-1.');
  const expectedMasFingerprint = normalizeFingerprint(required(env, 'DII_MAS_CLIENT_CERT_SHA256'));
  if (!/^[A-F0-9]{64}$/.test(expectedMasFingerprint)) throw new TypeError('DII_MAS_CLIENT_CERT_SHA256 is invalid.');
  const expectedAuthorityRegistration = required(env, 'DII_MAS_REGISTRATION_AUTHORITY');
  const expectedAuthorityAuthorization = required(env, 'DII_MAS_AUTHORIZATION_AUTHORITY');
  const masKeyId = required(env, 'IDENTITY_MAS_REQUEST_KEY_ID');
  if (masKeyId !== MAS_REQUEST_KEY_ID) throw new Error('Unexpected MAS request-signing key ID.');
  if (required(env, 'IDENTITY_MAS_REQUEST_KEY_ALGORITHM') !== 'ED25519_SHA_512') {
    throw new Error('Only the approved MAS Ed25519 request-signing key is accepted.');
  }
  const masPublicKey = createPublicKey(required(env, 'IDENTITY_MAS_REQUEST_PUBLIC_KEY_PEM'));
  if (masPublicKey.asymmetricKeyType !== 'ed25519') throw new Error('MAS request public key must be Ed25519.');
  const tls = await loadTls(env);
  const policy = loadFreshness(env);
  const kms = kmsClient ?? createKmsRestClient({ region: KMS_REGION, env });
  const keyMetadata = await kms.send({ operation: 'DescribeKey', input: { KeyId: RESPONSE_KMS_KEY_ID } });
  const metadata = keyMetadata?.KeyMetadata;
  if (metadata?.Enabled !== true || metadata?.KeyState !== 'Enabled' ||
      metadata?.KeySpec !== 'ECC_NIST_EDWARDS25519' || metadata?.KeyUsage !== 'SIGN_VERIFY') {
    throw new Error('Dedicated DII MAS response-signing KMS key is not enabled Ed25519.');
  }
  const publicResult = await kms.send({ operation: 'GetPublicKey', input: { KeyId: RESPONSE_KMS_KEY_ID } });
  if (publicResult?.KeySpec !== 'ECC_NIST_EDWARDS25519' ||
      typeof publicResult.PublicKey !== 'string') {
    throw new Error('Dedicated DII MAS response-signing public key is unavailable.');
  }
  const responsePublicKey = createPublicKey({
    key: Buffer.from(publicResult.PublicKey, 'base64'), format: 'der', type: 'spki',
  });
  if (responsePublicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Dedicated DII MAS response-signing public key is not Ed25519.');
  }
  async function sign(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > 16 * 1024) {
      throw new TypeError('DII MAS signing input must be bounded exact bytes.');
    }
    const message = Buffer.from(bytes);
    const result = await kms.send({
      operation: 'Sign',
      input: { KeyId: RESPONSE_KMS_KEY_ID, Message: message, MessageType: 'RAW', SigningAlgorithm: 'ED25519_SHA_512' },
    });
    const signature = typeof result?.Signature === 'string'
      ? Buffer.from(result.Signature, 'base64')
      : result?.Signature instanceof Uint8Array ? Buffer.from(result.Signature) : null;
    if (!signature || signature.byteLength !== 64 ||
        !verifyEd25519(null, message, responsePublicKey, signature)) {
      throw new Error('DII MAS response-signing KMS result failed local Ed25519 verification.');
    }
    return new Uint8Array(signature);
  }
  function resolvePeerCertificate(input) {
    const san = typeof input?.subjectAltName === 'string' ? input.subjectAltName : '';
    const validTo = Date.parse(input?.validTo ?? '');
    const validFrom = Date.parse(input?.validFrom ?? '');
    const accepted = fingerprint(input?.fingerprint256 ?? '') === expectedMasFingerprint &&
      san.includes('URI:' + MAS_IDENTITY) &&
      Number.isFinite(validFrom) && Number.isFinite(validTo) &&
      validFrom <= Date.now() && validTo > Date.now();
    return accepted ? Object.freeze({
      active: true, serviceIdentity: 'mas', fingerprint256: input.fingerprint256,
    }) : null;
  }
  async function healthCheck() {
    try {
      if (Date.parse(tls.certificate.validTo) <= Date.now()) return false;
      const current = await kms.send({ operation: 'DescribeKey', input: { KeyId: RESPONSE_KMS_KEY_ID } });
      return current?.KeyMetadata?.Enabled === true &&
        current.KeyMetadata.KeyState === 'Enabled' &&
        current.KeyMetadata.KeySpec === 'ECC_NIST_EDWARDS25519'; // gitleaks:allow — public AWS KMS key-spec enum, not a credential.
    } catch { return false; }
  }
  return Object.freeze({
    tlsOptions: Object.freeze({ key: tls.key, cert: tls.cert, ca: tls.ca }),
    masPublicKey,
    resolvePeerCertificate,
    sign,
    healthCheck,
    policy,
    expectedAuthorityRegistration,
    expectedAuthorityAuthorization,
    close: () => kms.destroy?.(),
  });
}

export async function createDiiMasRegistrationTrustProvider({ env = process.env, kmsClient } = {}) {
  const shared = await createShared({ env, kmsClient });
  return Object.freeze({
    tlsOptions: shared.tlsOptions,
    expectedAuthority: shared.expectedAuthorityRegistration,
    resolvePeerCertificate: shared.resolvePeerCertificate,
    resolveMasPublicKey: async ({ keyId, algorithm }) =>
      keyId === MAS_REQUEST_KEY_ID && algorithm === 'ed25519'
        ? Object.freeze({ active: true, serviceIdentity: 'mas', publicKey: shared.masPublicKey })
        : null,
    authorizeOperation: async ({ operation, tenantId, clientId, principalType, principalRef, subjectRef }) => {
      if (typeof tenantId !== 'string' || !tenantId || typeof clientId !== 'string' || !clientId) return false;
      if (operation === 'dii.identity.register') {
        return ['person', 'organisation', 'service'].includes(principalType);
      }
      if (operation === 'dii.identity.resolve') return typeof principalRef === 'string' && principalRef.length > 0;
      if (operation === 'dii.identity.resolve_subject_reference') {
        return typeof subjectRef === 'string' && subjectRef.length >= 16 && subjectRef.length <= 256;
      }
      return false;
    },
    diiSigningKeyProvider: async () => Object.freeze({
      active: true, keyId: RESPONSE_SIGNING_KEY_ID, sign: shared.sign,
    }),
    freshness: Object.freeze({
      maxAgeSeconds: shared.policy.maxAgeSeconds,
      maxFutureSkewSeconds: shared.policy.maxFutureSkewSeconds,
    }),
    healthCheck: shared.healthCheck,
    close: shared.close,
  });
}

export async function createDiiMasAuthorizationTrustProvider({ env = process.env, kmsClient } = {}) {
  const shared = await createShared({ env, kmsClient });
  const now = () => new Date();
  const peerIdentity = Object.freeze({ serviceIdentity: 'mas', fingerprint256: required(env, 'DII_MAS_CLIENT_CERT_SHA256') });
  return Object.freeze({
    tlsOptions: shared.tlsOptions,
    authenticateTransport: async requestContext => {
      const transport = requestContext?.transport;
      const certificate = transport?.peerCertificate;
      if (transport?.encrypted !== true || transport?.authorized !== true || !certificate?.raw) return null;
      const peer = shared.resolvePeerCertificate({
        fingerprint256: certificate.fingerprint256,
        subjectAltName: certificate.subjectaltname,
        validFrom: certificate.valid_from,
        validTo: certificate.valid_to,
      });
      return peer ? Object.freeze({
        peerIdentity: Object.freeze({ ...peer, fingerprint256: fingerprint(certificate.fingerprint256) }),
        tenantContext: Object.freeze({ authorityId: 'metadusk-dii', environment: 'production' }),
      }) : null;
    },
    validatePeerIdentity: async peer => peer?.serviceIdentity === 'mas' &&
      fingerprint(peer.fingerprint256 ?? '') === fingerprint(peerIdentity.fingerprint256),
    validateRequestTarget: async request => request?.method === 'POST' &&
      request?.url === '/v1/mas/authorization/decision' &&
      request?.headers?.host === shared.expectedAuthorityAuthorization,
    resolveTrustedKey: async ({ keyId, algorithm, peerIdentity: peer }) =>
      peer?.serviceIdentity === 'mas' && keyId === MAS_REQUEST_KEY_ID && algorithm === 'ed25519'
        ? shared.masPublicKey : null,
    verifySignature: async ({ key, signature, signingString, algorithm, keyId, peerIdentity: peer }) =>
      algorithm === 'ed25519' && keyId === MAS_REQUEST_KEY_ID &&
      peer?.serviceIdentity === 'mas' && signature instanceof Uint8Array &&
      typeof signingString === 'string' &&
      verifyEd25519(null, Buffer.from(signingString, 'utf8'), key, signature),
    now,
    clockSkew: Object.freeze({
      forward: shared.policy.maxFutureSkewSeconds * 1000,
      delay: shared.policy.maxAgeSeconds * 1000,
    }),
    validateFreshness: ({ created, expires, now: current }) => {
      const seconds = Math.floor(current.getTime() / 1000);
      return Number.isSafeInteger(created) && Number.isSafeInteger(expires) &&
        created <= seconds + shared.policy.maxFutureSkewSeconds &&
        created >= seconds - shared.policy.maxAgeSeconds &&
        expires >= seconds && expires > created &&
        expires - created <= shared.policy.maxAgeSeconds;
    },
    resolveResponseSigning: async ({ requestContext, transport }) => {
      if (!transport?.peerIdentity || transport.peerIdentity.serviceIdentity !== 'mas' ||
          requestContext?.authority !== shared.expectedAuthorityAuthorization) return null;
      return Object.freeze({
        keyId: RESPONSE_SIGNING_KEY_ID,
        signer: shared.sign,
        created: Math.floor(now().getTime() / 1000),
        expiresAfter: shared.policy.responseValiditySeconds,
      });
    },
    createDecisionWindow: ({ now: current }) => ({
      evaluatedAt: current.toISOString(),
      expiresAt: new Date(current.getTime() + shared.policy.decisionValiditySeconds * 1000).toISOString(),
    }),
    createDecisionWindow: ({ now: current }) => ({
      evaluatedAt: current.toISOString(),
      expiresAt: new Date(current.getTime() + shared.policy.decisionValiditySeconds * 1000).toISOString(),
    }),
    healthCheck: shared.healthCheck,
    close: shared.close,
  });
}

export default createDiiMasRegistrationTrustProvider;
