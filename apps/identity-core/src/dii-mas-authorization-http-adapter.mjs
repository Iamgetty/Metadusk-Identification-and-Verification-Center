import { processMasAuthorizationExchange } from './dii-mas/authorization-exchange.mjs';

function reject(message, code) {
  throw Object.assign(new Error(message), { code });
}

/**
 * Node HTTP boundary for MAS -> DII authorization.
 *
 * Transport authentication, tenant binding, trusted key lookup, freshness and
 * response-key custody are mandatory injected policy ports. This adapter does
 * not infer trust from forwarded headers or provision credentials.
 */
export class DiiMasAuthorizationHttpAdapter {
  constructor({
    runtime,
    serviceChannel,
    validatePeerIdentity,
    validateRequestTarget,
    resolveTrustedKey,
    verifySignature,
    now,
    clockSkew,
    validateFreshness,
    resolveResponseSigning,
  } = {}) {
    if (!runtime || typeof runtime.service?.decide !== 'function' ||
        typeof runtime.consumeVerifiedRequest !== 'function') {
      throw new TypeError('The durable DII MAS authorization runtime is required.');
    }
    if (!serviceChannel || typeof serviceChannel.authenticateTransport !== 'function') {
      throw new TypeError('An authenticated MAS service-channel adapter is required.');
    }
    for (const [name, value] of Object.entries({
      validatePeerIdentity, validateRequestTarget, resolveTrustedKey,
      verifySignature, now, validateFreshness, resolveResponseSigning,
    })) {
      if (typeof value !== 'function') throw new TypeError(name + ' provider is required.');
    }
    if (!clockSkew || !Number.isFinite(clockSkew.forward) ||
        !Number.isFinite(clockSkew.delay) || clockSkew.forward < 0 || clockSkew.delay < 0) {
      throw new TypeError('An explicit RFC 9421 parser clock-skew policy is required.');
    }
    this.runtime = runtime;
    this.serviceChannel = serviceChannel;
    this.trust = Object.freeze({
      validatePeerIdentity, validateRequestTarget, resolveTrustedKey,
      verifySignature, now, clockSkew: Object.freeze({ ...clockSkew }), validateFreshness,
    });
    this.resolveResponseSigning = resolveResponseSigning;
  }

  async handle({ requestContext, request, response, rawBody } = {}) {
    if (!requestContext || !request || !response || response.req !== request) {
      reject('The exact incoming Node request and its paired response are required.', 'DII_MAS_HTTP_CONTEXT_REQUIRED');
    }
    if (!Buffer.isBuffer(rawBody)) reject('The exact raw HTTP request body Buffer is required.', 'DII_MAS_RAW_BODY_REQUIRED');

    const transport = await this.serviceChannel.authenticateTransport(requestContext);
    if (!transport || typeof transport !== 'object' ||
        !transport.peerIdentity || !transport.tenantContext) {
      reject('Authenticated MAS transport must resolve a peer identity and tenant context.', 'DII_MAS_TRANSPORT_IDENTITY_REQUIRED');
    }

    const signing = await this.resolveResponseSigning({ requestContext, transport });
    if (!signing || typeof signing.keyId !== 'string' || !signing.keyId ||
        typeof signing.signer !== 'function' ||
        !Number.isSafeInteger(signing.created) ||
        !Number.isSafeInteger(signing.expiresAfter) || signing.expiresAfter <= 0) {
      reject('An approved DII response signing key and freshness policy are required.', 'DII_MAS_SIGNER_CONFIG_REQUIRED');
    }

    const result = await processMasAuthorizationExchange({
      request,
      rawBody,
      response,
      tenantContext: transport.tenantContext,
      peerIdentity: transport.peerIdentity,
      runtime: this.runtime,
      ...this.trust,
      responseKeyId: signing.keyId,
      responseSigner: signing.signer,
      responseCreated: signing.created,
      responseExpiresAfter: signing.expiresAfter,
    });

    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Content-Length', String(result.rawBody.byteLength));
    response.end(result.rawBody);
    return Object.freeze({ verification: result.verification, decision: result.decision });
  }
}
