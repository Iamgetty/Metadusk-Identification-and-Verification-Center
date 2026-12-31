import { verifyMasRequest, signDiiResponse } from './http-message-signatures.mjs';

function reject(message, code) {
  throw Object.assign(new Error(message), { code });
}

function contentTypeOf(request) {
  const headers = typeof request?.getHeaders === 'function' ? request.getHeaders() : request?.headers;
  const values = Object.entries(headers ?? {}).filter(([name]) => name.toLowerCase() === 'content-type');
  if (values.length !== 1 || typeof values[0][1] !== 'string') return null;
  return values[0][1].split(';', 1)[0].trim().toLowerCase();
}

/**
 * Complete transport-neutral MAS -> DII authorization exchange.
 *
 * Trust providers (mTLS, target allowlist, key resolution, Ed25519 verification,
 * clock and freshness) are injected and must be configured from an approved
 * deployment trust policy. No default trust, key, URL, clock-skew or TTL exists.
 */
export async function processMasAuthorizationExchange({
  request,
  rawBody,
  response,
  tenantContext,
  peerIdentity,
  runtime,
  validatePeerIdentity,
  validateRequestTarget,
  resolveTrustedKey,
  verifySignature,
  now,
  clockSkew,
  validateFreshness,
  responseKeyId,
  responseSigner,
  responseCreated,
  responseExpiresAfter,
  verifyRequest = verifyMasRequest,
  signResponse = signDiiResponse,
} = {}) {
  if (!request || !response || response.req !== request) {
    reject('The HTTP response must retain the exact incoming request object.', 'DII_MAS_RESPONSE_REQUEST_REQUIRED');
  }
  if (!runtime || typeof runtime.service?.decide !== 'function' ||
      typeof runtime.consumeVerifiedRequest !== 'function') {
    reject('The durable DII authorization runtime and replay guard are required.', 'DII_MAS_RUNTIME_REQUIRED');
  }
  if (!(rawBody instanceof Uint8Array)) reject('Exact raw request bytes are required.', 'DII_MAS_RAW_BODY_REQUIRED');
  if (contentTypeOf(request) !== 'application/json') reject('MAS authorization requests must use application/json.', 'DII_MAS_CONTENT_TYPE_REJECTED');
  if (!responseKeyId || typeof responseSigner !== 'function' ||
      !Number.isSafeInteger(responseCreated) || !Number.isSafeInteger(responseExpiresAfter) || responseExpiresAfter <= 0) {
    reject('DII response signing configuration must be explicitly valid before request processing.', 'DII_MAS_SIGNER_CONFIG_REQUIRED');
  }
  if (typeof response.setHeader !== 'function' && (!response.headers || typeof response.headers !== 'object')) {
    reject('Mutable HTTP response headers are required.', 'DII_MAS_RESPONSE_HEADERS_UNAVAILABLE');
  }

  const verified = await verifyRequest({
    request, rawBody, tenantContext, peerIdentity,
    validatePeerIdentity, validateRequestTarget, resolveTrustedKey,
    verifySignature, now, clockSkew, validateFreshness,
  });
  if (!verified || verified.verified !== true ||
      typeof verified.keyId !== 'string' || typeof verified.correlationId !== 'string' ||
      !Number.isSafeInteger(verified.signatureCreated) ||
      !Number.isSafeInteger(verified.signatureExpires)) {
    reject('Signature verifier did not return complete verified metadata.', 'DII_MAS_VERIFIED_METADATA_INVALID');
  }

  const consumed = await runtime.consumeVerifiedRequest({
    verified,
    rawBody: new Uint8Array(rawBody),
  });
  if (consumed !== true) reject('MAS request correlation has already been consumed.', 'DII_MAS_REPLAY_REJECTED');

  let authorizationRequest;
  try {
    authorizationRequest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBody));
  } catch {
    reject('MAS authorization request body must be valid UTF-8 JSON.', 'DII_MAS_BODY_INVALID');
  }
  if (!authorizationRequest || typeof authorizationRequest !== 'object' || Array.isArray(authorizationRequest)) {
    reject('MAS authorization request must be a JSON object.', 'DII_MAS_BODY_INVALID');
  }

  const requestTenantId = authorizationRequest.tenantId;
  if (typeof requestTenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(requestTenantId)) {
    reject('The signed authorization request must contain a canonical tenant ID.', 'DII_MAS_TENANT_CONTEXT_MISMATCH');
  }
  // A single MAS workload certificate serves multiple tenants. The transport
  // context is therefore authority-scoped; the tenant is bound only after the
  // exact request body has passed Ed25519 signature and freshness verification.
  if (typeof tenantContext?.tenantId === 'string') {
    if (requestTenantId !== tenantContext.tenantId) {
      reject('The signed authorization request tenant must match the pinned transport tenant.', 'DII_MAS_TENANT_CONTEXT_MISMATCH');
    }
  } else if (typeof tenantContext?.authorityId !== 'string' ||
      tenantContext.authorityId.length === 0 || tenantContext.environment !== 'production') {
    reject('A trusted production authority context is required for multi-tenant MAS requests.', 'DII_MAS_TENANT_CONTEXT_MISMATCH');
  }

  const decision = await runtime.service.decide(authorizationRequest);
  const responseBody = new TextEncoder().encode(JSON.stringify(decision));
  response.statusCode = decision.decision === 'allow' ? 200 : 403;
  if (typeof response.setHeader === 'function') response.setHeader('Content-Type', 'application/json');
  else response.headers['Content-Type'] = 'application/json';

  await signResponse({
    response,
    request,
    rawBody: responseBody,
    keyId: responseKeyId,
    signer: responseSigner,
    created: responseCreated,
    expiresAfter: responseExpiresAfter,
  });
  return Object.freeze({ response, rawBody: responseBody, verification: verified, decision });
}
