import { createHash } from 'node:crypto';
import * as sh from 'structured-headers';
import {
  parseRFC9421RequestOrResponse,
  signAsRFC9421ToRequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';

export const DII_MAS_SIGNATURE_LABEL = 'mas-dii-v1';
export const DII_MAS_SIGNATURE_ALGORITHM = 'ed25519';
export const DII_MAS_CORRELATION_HEADER = 'x-mas-dii-correlation-id';

const REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest', DII_MAS_CORRELATION_HEADER,
]);

function reject(message, code = 'DII_MAS_SIGNATURE_REJECTED') {
  const error = new Error(message);
  error.code = code;
  throw error;
}

function requireRawBytes(rawBody) {
  if (!(rawBody instanceof Uint8Array)) reject('Exact raw request body bytes are required.', 'DII_MAS_RAW_BODY_REQUIRED');
}

function headerValue(message, wanted) {
  const target = wanted.toLowerCase();
  const headers = typeof message.getHeaders === 'function' ? message.getHeaders() : (message.headers || {});
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== target) continue;
    if (Array.isArray(value)) return value.length === 1 ? String(value[0]) : undefined;
    return value == null ? undefined : String(value);
  }
  return undefined;
}

function headerCount(message, wanted) {
  const target = wanted.toLowerCase();
  if (Array.isArray(message.rawHeaders)) {
    let count = 0;
    for (let i = 0; i < message.rawHeaders.length; i += 2) {
      if (String(message.rawHeaders[i]).toLowerCase() === target) count += 1;
    }
    return count;
  }
  if (message.headersDistinct && typeof message.headersDistinct === 'object') {
    const found = Object.entries(message.headersDistinct).find(([name]) => name.toLowerCase() === target);
    return found ? (Array.isArray(found[1]) ? found[1].length : 0) : 0;
  }
  const headers = typeof message.getHeaders === 'function' ? message.getHeaders() : (message.headers || {});
  const found = Object.entries(headers).filter(([name]) => name.toLowerCase() === target);
  if (found.length !== 1) return found.length;
  return Array.isArray(found[0][1]) ? found[0][1].length : found[0][1] == null ? 0 : 1;
}

function requireSingleHeaders(message, names) {
  for (const name of names) {
    if (headerCount(message, name) !== 1) reject(`Header ${name} must occur exactly once.`, 'DII_MAS_AMBIGUOUS_HEADER');
  }
}

function rejectLegacyFormat(message) {
  if (headerValue(message, 'authorization')?.startsWith('Signature ')) {
    reject('Legacy HTTP Signature Authorization format is not accepted.');
  }
  if (headerCount(message, 'digest') > 0) {
    reject('Legacy Digest is not accepted; RFC 9530 Content-Digest is required.');
  }
}

function assertContentDigestProfile(message) {
  const raw = headerValue(message, 'content-digest');
  if (!raw) reject('RFC 9530 Content-Digest is required.', 'DII_MAS_CONTENT_DIGEST_REQUIRED');
  let dictionary;
  try { dictionary = sh.parseDictionary(raw); }
  catch { reject('Content-Digest is malformed.', 'DII_MAS_CONTENT_DIGEST_INVALID'); }
  if (dictionary.size !== 1 || !dictionary.has('sha-256')) {
    reject('Content-Digest must contain exactly one SHA-256 member.', 'DII_MAS_CONTENT_DIGEST_INVALID');
  }
  const member = dictionary.get('sha-256');
  if (!Array.isArray(member) || !(member[0] instanceof sh.ByteSequence)) {
    reject('Content-Digest SHA-256 member is malformed.', 'DII_MAS_CONTENT_DIGEST_INVALID');
  }
}

function assertSignatureEnvelope(message) {
  requireSingleHeaders(message, ['signature', 'signature-input', 'content-digest', 'content-type']);
  rejectLegacyFormat(message);
  assertContentDigestProfile(message);
  let signatures;
  let inputs;
  try {
    signatures = sh.parseDictionary(headerValue(message, 'signature'));
    inputs = sh.parseDictionary(headerValue(message, 'signature-input'));
  } catch {
    reject('RFC 9421 signature fields are malformed.', 'DII_MAS_SIGNATURE_ENVELOPE_INVALID');
  }
  if (signatures.size !== 1 || inputs.size !== 1 ||
      !signatures.has(DII_MAS_SIGNATURE_LABEL) || !inputs.has(DII_MAS_SIGNATURE_LABEL)) {
    reject('Exactly one expected RFC 9421 signature label is required.', 'DII_MAS_SIGNATURE_ENVELOPE_INVALID');
  }
}

function assertFreshness(parsed, now, validateFreshness) {
  if (parsed.algorithm !== DII_MAS_SIGNATURE_ALGORITHM) {
    reject('Only the pinned Ed25519 HTTP signature algorithm is accepted.', 'DII_MAS_SIGNATURE_ALGORITHM_REJECTED');
  }
  if (typeof parsed.keyid !== 'string' || parsed.keyid.length === 0) {
    reject('A trusted key identifier is required.', 'DII_MAS_SIGNATURE_KEY_ID_REQUIRED');
  }
  if (!Number.isSafeInteger(parsed.created) || !Number.isSafeInteger(parsed.expires) || parsed.expires <= parsed.created) {
    reject('Signature created and expires parameters are mandatory and ordered.', 'DII_MAS_SIGNATURE_FRESHNESS_INVALID');
  }
  if (validateFreshness({ created: parsed.created, expires: parsed.expires, now }) !== true) {
    reject('Signature freshness policy rejected the request.', 'DII_MAS_SIGNATURE_FRESHNESS_INVALID');
  }
}

function assertTrustProviders(options) {
  for (const name of ['validatePeerIdentity', 'validateRequestTarget', 'resolveTrustedKey', 'verifySignature', 'now', 'validateFreshness']) {
    if (typeof options[name] !== 'function') reject(`Required trust provider ${name} is not configured.`, 'DII_MAS_TRUST_PROVIDER_REQUIRED');
  }
  if (!options.clockSkew || !Number.isFinite(options.clockSkew.forward) ||
      !Number.isFinite(options.clockSkew.delay) || options.clockSkew.forward < 0 || options.clockSkew.delay < 0) {
    reject('Explicit parser clock-skew policy is required.', 'DII_MAS_FRESHNESS_POLICY_REQUIRED');
  }
}

/**
 * Verifies an incoming MAS request. This authenticates message integrity and peer
 * identity only; callers must still apply DII authorization and the selected
 * identity authority's atomic replay/idempotency semantics before state changes.
 * This module intentionally owns no replay cache or durable state.
 */
export async function verifyMasRequest({
  request, rawBody, tenantContext, peerIdentity,
  validatePeerIdentity, validateRequestTarget, resolveTrustedKey,
  verifySignature, now, clockSkew, validateFreshness,
}) {
  requireRawBytes(rawBody);
  const options = { validatePeerIdentity, validateRequestTarget, resolveTrustedKey, verifySignature, now, clockSkew, validateFreshness };
  assertTrustProviders(options);
  requireSingleHeaders(request, ['signature', 'signature-input', 'content-digest', 'content-type', DII_MAS_CORRELATION_HEADER, 'host']);
  assertSignatureEnvelope(request);
  const correlationId = headerValue(request, DII_MAS_CORRELATION_HEADER);
  if (!correlationId) reject('MAS–DII correlation identifier is required.', 'DII_MAS_CORRELATION_REQUIRED');
  if (validateRequestTarget(request, tenantContext) !== true) reject('Request target is not trusted.', 'DII_MAS_REQUEST_TARGET_REJECTED');
  if (await validatePeerIdentity(peerIdentity, tenantContext) !== true) reject('mTLS peer identity was not accepted.', 'DII_MAS_MTLS_PEER_REJECTED');

  const digestValid = await verifyRFC9530DigestHeader(request, rawBody, {
    failOnNoDigest: true, verifyAll: true, algorithms: ['sha-256'],
  });
  if (digestValid !== true) reject('Content-Digest does not match the exact received body bytes.', 'DII_MAS_CONTENT_DIGEST_MISMATCH');

  const currentTime = now();
  if (!(currentTime instanceof Date) || !Number.isFinite(currentTime.getTime())) reject('Injected clock returned an invalid time.', 'DII_MAS_CLOCK_INVALID');
  let parsed;
  try {
    parsed = parseRFC9421RequestOrResponse(request, {
      clockSkew: { now: currentTime, forward: clockSkew.forward, delay: clockSkew.delay },
      requiredComponents: { rfc9421: [...REQUEST_COMPONENTS] },
    });
  } catch {
    reject('RFC 9421 parsing or required-component validation failed.', 'DII_MAS_SIGNATURE_PARSE_REJECTED');
  }
  if (parsed.version !== 'rfc9421' || parsed.value.length !== 1 || parsed.value[0][0] !== DII_MAS_SIGNATURE_LABEL) {
    reject('Only one RFC 9421 signature is accepted.', 'DII_MAS_SIGNATURE_ENVELOPE_INVALID');
  }
  const signature = parsed.value[0][1];
  assertFreshness(signature, currentTime, validateFreshness);

  let verified = false;
  try {
    verified = await verifyRFC9421Signature(parsed.value, {
      verifyAll: true,
      algorithms: [DII_MAS_SIGNATURE_ALGORITHM],
      resolveKey: async (context) => resolveTrustedKey({
        keyId: context.keyId,
        algorithm: context.algorithm,
        peerIdentity,
        tenantContext,
      }),
      verifier: async (context) => {
        if (!context.key || context.signatureAlgorithm !== DII_MAS_SIGNATURE_ALGORITHM) return false;
        return await verifySignature({
          key: context.key,
          signature: context.signature,
          signingString: context.signingString,
          algorithm: context.signatureAlgorithm,
          keyId: context.keyId,
          peerIdentity,
          tenantContext,
        }) === true;
      },
    });
  } catch {
    reject('RFC 9421 signature verification failed.', 'DII_MAS_SIGNATURE_INVALID');
  }
  if (verified !== true) reject('RFC 9421 signature verification failed.', 'DII_MAS_SIGNATURE_INVALID');
  return Object.freeze({
    verified: true,
    algorithm: DII_MAS_SIGNATURE_ALGORITHM,
    keyId: signature.keyid,
    correlationId,
    signatureCreated: signature.created,
    signatureExpires: signature.expires,
  });
}

/** Signs a response while binding it to the original request via RFC 9421 ;req components. */
export async function signDiiResponse({ response, request, rawBody, keyId, signer, created, expiresAfter }) {
  requireRawBytes(rawBody);
  if (!response || response.req !== request || !keyId || typeof signer !== 'function' ||
      !Number.isSafeInteger(created) || !Number.isSafeInteger(expiresAfter) || expiresAfter <= 0) {
    reject('Response signer, original request, key ID, creation time and expiry duration must be explicitly supplied.', 'DII_MAS_SIGNER_CONFIG_REQUIRED');
  }
  requireSingleHeaders(request, ['host', 'content-type', 'content-digest', DII_MAS_CORRELATION_HEADER]);
  requireSingleHeaders(response, ['content-type']);
  const digestHeader = `sha-256=:${createHash('sha256').update(rawBody).digest('base64')}:`;
  if (typeof response.setHeader === 'function') response.setHeader('Content-Digest', digestHeader);
  else response.headers['Content-Digest'] = digestHeader;

  const key = {
    keyId,
    algorithm: { name: 'Ed25519' },
    signatureAlgorithm: DII_MAS_SIGNATURE_ALGORITHM,
    signer: async ({ signingString }) => {
      const signature = await signer(new TextEncoder().encode(signingString));
      if (!(signature instanceof Uint8Array)) reject('Injected Ed25519 signer must return Uint8Array.');
      return signature;
    },
  };
  const identifiers = [
    '@status',
    ['@method', { req: true }],
    ['@authority', { req: true }],
    ['@path', { req: true }],
    'content-type',
    'content-digest',
    ['content-type', { req: true }],
    ['content-digest', { req: true }],
    [DII_MAS_CORRELATION_HEADER, { req: true }],
  ];
  await signAsRFC9421ToRequestOrResponse(response, {
    [DII_MAS_SIGNATURE_LABEL]: { key, identifiers, created, expiresAfter },
  });
  return response;
}


/**
 * Transport-neutral DII request pipeline for a verified MAS message.
 *
 * The callback is the application boundary: it must enforce DII authorization
 * and the selected identity authority's atomic replay/idempotency semantics
 * before any state change. This function owns no route, transport, persistence
 * or replay state and does not write the response to the network.
 */
export async function processVerifiedMasRequest({
  request,
  rawBody,
  response,
  tenantContext,
  peerIdentity,
  validatePeerIdentity,
  validateRequestTarget,
  resolveTrustedKey,
  verifySignature,
  now,
  clockSkew,
  validateFreshness,
  authorizeAndApply,
  responseKeyId,
  responseSigner,
  responseCreated,
  responseExpiresAfter,
}) {
  if (typeof authorizeAndApply !== 'function') {
    reject('An explicit DII authorization and idempotency handler is required.', 'DII_MAS_HANDLER_REQUIRED');
  }
  if (!response || response.req !== request) {
    reject('The HTTP response must retain the exact verified request object.', 'DII_MAS_RESPONSE_REQUEST_REQUIRED');
  }
  if (!responseKeyId || typeof responseSigner !== 'function' ||
      !Number.isSafeInteger(responseCreated) || !Number.isSafeInteger(responseExpiresAfter) || responseExpiresAfter <= 0) {
    reject('DII response signing configuration must be valid before application processing.', 'DII_MAS_SIGNER_CONFIG_REQUIRED');
  }
  if (typeof response.setHeader !== 'function' && (!response.headers || typeof response.headers !== 'object')) {
    reject('Mutable HTTP response headers are required before application processing.', 'DII_MAS_RESPONSE_HEADERS_UNAVAILABLE');
  }
  const verified = await verifyMasRequest({
    request,
    rawBody,
    tenantContext,
    peerIdentity,
    validatePeerIdentity,
    validateRequestTarget,
    resolveTrustedKey,
    verifySignature,
    now,
    clockSkew,
    validateFreshness,
  });
  const outcome = await authorizeAndApply({
    request,
    rawBody: new Uint8Array(rawBody),
    tenantContext,
    peerIdentity,
    verified,
  });
  if (!outcome || !Number.isInteger(outcome.statusCode) || outcome.statusCode < 100 ||
      outcome.statusCode > 599 || typeof outcome.contentType !== 'string' ||
      outcome.contentType.length === 0 || outcome.contentType.length > 256 ||
      /[\r\n]/.test(outcome.contentType) || !(outcome.rawBody instanceof Uint8Array)) {
    reject('DII handler must return a valid status, content type and exact raw response bytes.', 'DII_MAS_HANDLER_RESPONSE_INVALID');
  }
  response.statusCode = outcome.statusCode;
  if (typeof response.setHeader === 'function') response.setHeader('Content-Type', outcome.contentType);
  else if (response.headers && typeof response.headers === 'object') response.headers['Content-Type'] = outcome.contentType;
  else reject('Mutable HTTP response headers are required.', 'DII_MAS_RESPONSE_HEADERS_UNAVAILABLE');

  const responseBody = new Uint8Array(outcome.rawBody);
  await signDiiResponse({
    response,
    request,
    rawBody: responseBody,
    keyId: responseKeyId,
    signer: responseSigner,
    created: responseCreated,
    expiresAfter: responseExpiresAfter,
  });
  return Object.freeze({ response, rawBody: responseBody, verification: verified });
}
