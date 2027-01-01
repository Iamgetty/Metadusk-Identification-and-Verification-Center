import { createHash, createPrivateKey, createPublicKey, randomUUID, X509Certificate, verify as cryptoVerify } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { signAsRFC9421ToRequestOrResponse } from '@misskey-dev/node-http-message-signatures';

const LIFECYCLE_PATH = '/v1/internal/dii/identity-lifecycle';
const DII_SERVICE_IDENTITY = 'spiffe://metadusk/dii/production';
const SIGNATURE_LABEL = 'mas-dii-v1';
const REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest',
  'x-mas-dii-correlation-id',
]);
const ALLOWED_OUTCOMES = new Set(['applied', 'duplicate', 'stale']);
const OPAQUE_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$/;
const TENANT_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REASON_CODE = /^[a-z][a-z0-9._:-]{0,95}$/;

function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}
function requiredText(value, name, maximum = 512) {
  assert(typeof value === 'string' && value.length > 0 && value.length <= maximum &&
    value.trim() === value, name + ' is invalid.');
}
function normalizeFingerprint(value) {
  return String(value ?? '').replaceAll(':', '').toUpperCase();
}
function lifecyclePayload(event) {
  const fields = [
    'eventId', 'tenantId', 'identityId', 'principalRef', 'clientId',
    'principalType', 'subjectRef', 'eventType', 'status', 'statusVersion',
    'reasonCode', 'createdAt',
  ];
  const payload = Object.fromEntries(fields.map(field => [field, event?.[field]]));
  assert(payload.identityId === payload.principalRef, 'DII identity and principal references must match.');
  assert(['active', 'suspended', 'deleted'].includes(payload.status), 'DII lifecycle status is invalid.');
  assert(payload.eventType === 'identity.status.changed' && payload.principalType === 'person',
    'DII lifecycle event type or principal type is invalid.');
  assert(OPAQUE_REFERENCE.test(payload.eventId) &&
    OPAQUE_REFERENCE.test(payload.identityId) &&
    OPAQUE_REFERENCE.test(payload.principalRef) &&
    OPAQUE_REFERENCE.test(payload.subjectRef) &&
    TENANT_REFERENCE.test(payload.tenantId) &&
    TENANT_REFERENCE.test(payload.clientId) &&
    REASON_CODE.test(payload.reasonCode),
  'DII lifecycle references or reason code are invalid.');
  assert(Number.isSafeInteger(payload.statusVersion) && payload.statusVersion > 0 &&
    Number.isSafeInteger(payload.createdAt) && payload.createdAt > 0,
  'DII lifecycle version and timestamp are invalid.');
  for (const [field, max] of Object.entries({
    eventId: 256, tenantId: 128, identityId: 256, principalRef: 256,
    clientId: 128, subjectRef: 256, reasonCode: 96,
  })) requiredText(payload[field], field, max);
  return Object.freeze(payload);
}
function digest(rawBody) {
  return 'sha-256=:' + createHash('sha256').update(rawBody).digest('base64') + ':';
}
function validateCertificate(tlsOptions, expectedFingerprint) {
  assert(tlsOptions && typeof tlsOptions.cert === 'string' && typeof tlsOptions.key === 'string',
    'DII lifecycle outbound mTLS client certificate and private key are required.');
  const certificate = new X509Certificate(tlsOptions.cert);
  const privateKey = createPrivateKey(tlsOptions.key);
  const publicKey = createPublicKey(privateKey);
  assert(publicKey.export({ type: 'spki', format: 'der' }).compare(
    certificate.publicKey.export({ type: 'spki', format: 'der' })) === 0,
  'DII lifecycle client private key does not match its certificate.');
  assert(certificate.subjectAltName?.includes('URI:' + DII_SERVICE_IDENTITY),
    'DII lifecycle client certificate must carry the production DII SPIFFE identity.');
  const fingerprint = normalizeFingerprint(certificate.fingerprint256);
  assert(/^[A-F0-9]{64}$/.test(fingerprint) && fingerprint === normalizeFingerprint(expectedFingerprint),
    'DII lifecycle client certificate fingerprint does not match the configured pin.');
  const validFrom = Date.parse(certificate.validFrom);
  const validTo = Date.parse(certificate.validTo);
  assert(Number.isFinite(validFrom) && Number.isFinite(validTo) &&
    validFrom <= Date.now() && validTo > Date.now(),
  'DII lifecycle client certificate is not currently valid.');
  return certificate;
}
function readResponse(response, maximumBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0;
    response.on('data', chunk => {
      length += chunk.byteLength;
      if (length > maximumBytes) {
        response.destroy?.();
        reject(new Error('MAS lifecycle acknowledgement exceeded its size limit.'));
        return;
      }
      chunks.push(Buffer.from(chunk));
    });
    response.on('error', reject);
    response.on('end', () => resolve({
      statusCode: response.statusCode,
      contentType: response.headers?.['content-type'] ?? '',
      body: Buffer.concat(chunks, length),
    }));
  });
}

/**
 * DII -> MAS lifecycle delivery over pinned mTLS and RFC 9421 / RFC 9530.
 * State Authority remains the only outbox/retry authority; this provider owns
 * no queue, local persistence, timer or retry loop.
 */
export function createDiiMasLifecycleHttpProvider({
  endpoint,
  expectedAuthority,
  expectedKeyId,
  expectedClientFingerprintSha256,
  tlsOptions,
  signingKeyProvider,
  requestImpl = httpsRequest,
  validateClientCertificate = validateCertificate,
  clock = Date.now,
  requestTimeoutMs = 5000,
  signatureLifetimeSeconds = 60,
  maximumResponseBytes = 16 * 1024,
} = {}) {
  requiredText(endpoint, 'endpoint', 2048);
  requiredText(expectedAuthority, 'expectedAuthority', 255);
  requiredText(expectedKeyId, 'expectedKeyId', 128);
  assert(typeof requestImpl === 'function' && typeof validateClientCertificate === 'function' &&
    typeof clock === 'function',
    'DII lifecycle HTTP request and clock providers are required.');
  assert(typeof signingKeyProvider === 'function', 'A distinct DII lifecycle Ed25519 signing-key provider is required.');
  assert(Number.isSafeInteger(requestTimeoutMs) && requestTimeoutMs >= 100 &&
    requestTimeoutMs <= 30_000, 'DII lifecycle request timeout is invalid.');
  assert(Number.isSafeInteger(signatureLifetimeSeconds) && signatureLifetimeSeconds >= 1 &&
    signatureLifetimeSeconds <= 60, 'DII lifecycle signature lifetime is invalid.');
  assert(Number.isSafeInteger(maximumResponseBytes) && maximumResponseBytes >= 256 &&
    maximumResponseBytes <= 16 * 1024, 'MAS lifecycle response size limit is invalid.');

  const target = new URL(endpoint);
  assert(target.protocol === 'https:' && target.host.toLowerCase() === expectedAuthority.toLowerCase() &&
    target.pathname === LIFECYCLE_PATH && !target.search && !target.hash &&
    !target.username && !target.password,
  'DII lifecycle endpoint must be the exact HTTPS MAS authority and route.');
  const certificate = validateClientCertificate(tlsOptions, expectedClientFingerprintSha256);
  const clientFingerprint = normalizeFingerprint(certificate?.fingerprint256);
  assert(/^[A-F0-9]{64}$/.test(clientFingerprint) &&
    clientFingerprint === normalizeFingerprint(expectedClientFingerprintSha256),
  'DII lifecycle client certificate fingerprint does not match the configured pin.');
  assert(Number.isFinite(Date.parse(certificate.validTo)) &&
    Date.parse(certificate.validTo) > clock(),
  'DII lifecycle client certificate is expired.');

  async function activeSigner() {
    const material = await signingKeyProvider();
    if (!material || material.active !== true || material.keyId !== expectedKeyId ||
        typeof material.sign !== 'function') {
      throw new Error('DII lifecycle request signing key is unavailable or has the wrong key ID.');
    }
    return material;
  }

  async function healthCheck() {
    try {
      if (Date.parse(certificate.validTo) <= clock()) return false;
      const material = await activeSigner();
      if (typeof material.healthCheck === 'function' && await material.healthCheck() !== true) return false;
      return true;
    } catch { return false; }
  }

  async function applyIdentityLifecycleEvent(input) {
    const event = lifecyclePayload(input);
    const body = Buffer.from(JSON.stringify(event), 'utf8');
    if (body.byteLength < 1 || body.byteLength > 16 * 1024) {
      throw new TypeError('DII lifecycle event exceeds the MAS request body limit.');
    }
    const material = await activeSigner();
    const correlationId = randomUUID();
    const nowMs = clock();
    if (!Number.isFinite(nowMs)) throw new TypeError('DII lifecycle clock is invalid.');
    const created = Math.floor(nowMs / 1000);
    const headers = {
      host: expectedAuthority,
      'content-type': 'application/json',
      'content-digest': digest(body),
      'x-mas-dii-correlation-id': correlationId,
    };
    const requestMessage = {
      method: 'POST',
      url: target.href,
      headers,
    };
    const signingKey = {
      keyId: material.keyId,
      algorithm: { name: 'Ed25519' },
      signatureAlgorithm: 'ed25519',
      signer: async ({ signingString }) => {
        const signature = await material.sign(new TextEncoder().encode(signingString));
        if (!(signature instanceof Uint8Array) || signature.byteLength !== 64) {
          throw new Error('DII lifecycle signer must return an exact 64-byte Ed25519 signature.');
        }
        return Buffer.from(signature);
      },
    };
    await signAsRFC9421ToRequestOrResponse(requestMessage, {
      [SIGNATURE_LABEL]: {
        key: signingKey,
        identifiers: [...REQUEST_COMPONENTS],
        created,
        expiresAfter: signatureLifetimeSeconds,
        nonce: correlationId,
      },
    });

    const response = await new Promise((resolve, reject) => {
      let request;
      try {
        request = requestImpl(target, {
          method: 'POST',
          headers: requestMessage.headers,
          cert: tlsOptions.cert,
          key: tlsOptions.key,
          minVersion: 'TLSv1.2',
          rejectUnauthorized: true,
          servername: expectedAuthority,
        }, incoming => {
          readResponse(incoming, maximumResponseBytes).then(resolve, reject);
        });
      } catch (error) { reject(error); return; }
      request.on('error', reject);
      request.setTimeout?.(requestTimeoutMs, () => {
        request.destroy(new Error('MAS lifecycle request timed out.'));
      });
      request.end(body);
    });

    if (response.statusCode !== 200 ||
        !/^application\/json(?:\s*;|$)/i.test(response.contentType)) {
      throw new Error('MAS lifecycle endpoint did not return an authenticated JSON acknowledgement.');
    }
    let acknowledgement;
    try { acknowledgement = JSON.parse(response.body.toString('utf8')); }
    catch { throw new Error('MAS lifecycle acknowledgement is invalid JSON.'); }
    if (!acknowledgement || typeof acknowledgement !== 'object' || Array.isArray(acknowledgement) ||
        acknowledgement.acknowledged !== true || acknowledgement.eventId !== event.eventId ||
        !ALLOWED_OUTCOMES.has(acknowledgement.outcome)) {
      throw new Error('MAS lifecycle acknowledgement does not match the delivered event.');
    }
    return Object.freeze(acknowledgement);
  }

  return Object.freeze({
    applyIdentityLifecycleEvent,
    healthCheck,
    clientCertificateFingerprintSha256: clientFingerprint,
    expectedAuthority,
    endpoint: target.href,
  });
}

export default createDiiMasLifecycleHttpProvider;
