import { createServer as createHttpsServer } from 'node:https';
import { DiiMasAuthorizationHttpAdapter } from './dii-mas-authorization-http-adapter.mjs';
import {
  createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence,
  createDiiMasAuthorizationDecisionRuntimeFromStateAuthority,
} from './dii-mas-authorization-decision-runtime.mjs';
import { assertNoDuplicateDiiMasSecurityHeaders } from './dii-mas-http-header-policy.mjs';

/**
 * First-party authorization exchange composition. Durable identity,
 * organisation, client/resource, subject-link, policy and replay authorities
 * come from exactly one explicitly selected persistence composition: the
 * legacy customer PostgreSQL adapter or the first-party DII State Authority.
 * Certificate/key and freshness policy are supplied by a separately approved
 * operator trust provider.
 */
export function createDiiMasAuthorizationHttpRuntime({
  persistence,
  stateAuthorityRuntime,
  trustProvider,
  createDecisionWindow,
  now,
} = {}) {
  if (Boolean(persistence) === Boolean(stateAuthorityRuntime)) {
    throw new TypeError('Select exactly one DII MAS authorization persistence composition.');
  }
  if (persistence && (!persistence.masSubjectReferenceRegistry ||
      !persistence.masClientResourceRegistry || !persistence.masRequestReplayRegistry ||
      !persistence.organisationRegistry || !persistence.serviceIdentityRegistry)) {
    throw new TypeError('Complete DII PostgreSQL MAS, identity and organisation persistence is required.');
  }
  if (stateAuthorityRuntime && (
      typeof stateAuthorityRuntime.healthCheck !== 'function' ||
      !stateAuthorityRuntime.subjectReferenceRegistry ||
      !stateAuthorityRuntime.clientResourceContextRegistry ||
      !stateAuthorityRuntime.requestReplayRegistry ||
      !stateAuthorityRuntime.organisationRegistry ||
      !stateAuthorityRuntime.serviceIdentityRegistry ||
      !stateAuthorityRuntime.authorizationPolicyRegistry)) {
    throw new TypeError('Complete durable DII State Authority authorization providers are required.');
  }
  if (!trustProvider?.tlsOptions?.key || !trustProvider.tlsOptions.cert || !trustProvider.tlsOptions.ca) {
    throw new TypeError('Dedicated DII MAS authorization listener requires server key, certificate and client CA.');
  }
  if (typeof trustProvider.healthCheck !== 'function' ||
      typeof trustProvider.authenticateTransport !== 'function' ||
      typeof trustProvider.validatePeerIdentity !== 'function' ||
      typeof trustProvider.validateRequestTarget !== 'function' ||
      typeof trustProvider.resolveTrustedKey !== 'function' ||
      typeof trustProvider.verifySignature !== 'function' ||
      typeof trustProvider.now !== 'function' ||
      typeof trustProvider.validateFreshness !== 'function' ||
      typeof trustProvider.resolveResponseSigning !== 'function' ||
      !trustProvider.clockSkew ||
      !Number.isFinite(trustProvider.clockSkew.forward) || trustProvider.clockSkew.forward < 0 ||
      !Number.isFinite(trustProvider.clockSkew.delay) || trustProvider.clockSkew.delay < 0) {
    throw new TypeError('MAS authorization trust provider is incomplete.');
  }
  if (typeof createDecisionWindow !== 'function') {
    throw new TypeError('An explicit DII authorization-decision validity policy is required.');
  }

  const decisionRuntime = stateAuthorityRuntime
    ? createDiiMasAuthorizationDecisionRuntimeFromStateAuthority({
      stateAuthorityRuntime, createDecisionWindow, ...(now ? { now } : {}),
    })
    : createDiiMasAuthorizationDecisionRuntimeFromPostgresPersistence({
      persistence, createDecisionWindow, ...(now ? { now } : {}),
    });
  const adapter = new DiiMasAuthorizationHttpAdapter({
    runtime: decisionRuntime,
    serviceChannel: { authenticateTransport: trustProvider.authenticateTransport.bind(trustProvider) },
    validatePeerIdentity: trustProvider.validatePeerIdentity.bind(trustProvider),
    validateRequestTarget: trustProvider.validateRequestTarget.bind(trustProvider),
    resolveTrustedKey: trustProvider.resolveTrustedKey.bind(trustProvider),
    verifySignature: trustProvider.verifySignature.bind(trustProvider),
    now: trustProvider.now.bind(trustProvider),
    clockSkew: trustProvider.clockSkew,
    validateFreshness: trustProvider.validateFreshness.bind(trustProvider),
    resolveResponseSigning: trustProvider.resolveResponseSigning.bind(trustProvider),
  });
  return Object.freeze({
    adapter,
    decisionRuntime,
    tlsOptions: trustProvider.tlsOptions,
    healthCheck: async () => {
      try {
        return await trustProvider.healthCheck() === true &&
          await decisionRuntime.healthCheck() === true;
      } catch { return false; }
    },
    ...(typeof trustProvider.close === 'function' ? { close: trustProvider.close.bind(trustProvider) } : {}),
  });
}

/** Dedicated internal mTLS HTTPS listener; never shares the browser-facing port. */
export function createDiiMasAuthorizationHttpServer({
  adapter,
  tlsOptions,
  maxBodyBytes = 16 * 1024,
} = {}) {
  if (!adapter || typeof adapter.handle !== 'function') {
    throw new TypeError('A complete DII MAS authorization adapter is required.');
  }
  if (!tlsOptions?.key || !tlsOptions.cert || !tlsOptions.ca) {
    throw new TypeError('DII MAS authorization listener requires server key, certificate and client CA.');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > 16 * 1024) {
    throw new TypeError('DII MAS authorization request body limit is invalid.');
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBodyBytes) {
        for (const part of chunks) part.fill(0);
        throw Object.assign(new Error('Request body is too large.'), { status: 413, code: 'DII_MAS_BODY_TOO_LARGE' });
      }
      chunks.push(Buffer.from(chunk));
    }
    if (!size) throw Object.assign(new Error('Request body is required.'), { status: 400, code: 'DII_MAS_BODY_INVALID' });
    const body = Buffer.concat(chunks, size);
    for (const part of chunks) part.fill(0);
    return body;
  }

  const handler = async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/v1/mas/authorization/decision') {
      res.writeHead(404, { 'cache-control': 'no-store' });
      return res.end();
    }
    const socket = req.socket;
    const certificate = socket.getPeerCertificate?.(true);
    const requestContext = {
      method: req.method,
      requestTarget: req.url,
      authority: typeof req.headers.host === 'string' ? req.headers.host : null,
      headers: req.headers,
      rawHeaders: Object.freeze([...(req.rawHeaders ?? [])]),
      remoteAddress: typeof socket.remoteAddress === 'string' ? socket.remoteAddress : null,
      transport: {
        encrypted: socket.encrypted === true,
        authorized: socket.authorized === true,
        authorizationError: socket.authorizationError ?? null,
        peerCertificate: certificate && Object.keys(certificate).length ? certificate : null,
      },
    };
    let rawBody;
    try {
      assertNoDuplicateDiiMasSecurityHeaders(requestContext.rawHeaders);
      const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
      if (contentType !== 'application/json' && contentType !== 'application/json; charset=utf-8') {
        throw Object.assign(new Error('A JSON request body is required.'), { status: 415, code: 'DII_MAS_CONTENT_TYPE_REJECTED' });
      }
      rawBody = await readBody(req);
      await adapter.handle({ requestContext, request: req, response: res, rawBody });
    } catch (error) {
      if (!res.headersSent) {
        const status = Number.isInteger(error?.status) ? error.status
          : ({
            DII_MAS_MTLS_PEER_REJECTED: 401,
            DII_MAS_SIGNATURE_INVALID: 401,
            DII_MAS_SIGNATURE_REJECTED: 401,
            DII_MAS_SIGNATURE_PARSE_REJECTED: 401,
            DII_MAS_SIGNATURE_ENVELOPE_INVALID: 401,
            DII_MAS_SIGNATURE_FRESHNESS_INVALID: 401,
            DII_MAS_SIGNATURE_ALGORITHM_REJECTED: 401,
            DII_MAS_SIGNATURE_KEY_ID_REQUIRED: 401,
            DII_MAS_CONTENT_DIGEST_REQUIRED: 401,
            DII_MAS_CONTENT_DIGEST_INVALID: 401,
            DII_MAS_CONTENT_DIGEST_MISMATCH: 401,
            DII_MAS_AMBIGUOUS_HEADER: 400,
            DII_MAS_REQUEST_TARGET_REJECTED: 401,
            DII_MAS_REPLAY_REJECTED: 409,
            DII_MAS_BODY_INVALID: 400,
            DII_MAS_CONTRACT_INVALID: 400,
            DII_MAS_CONTENT_TYPE_REJECTED: 415,
            DII_MAS_TRANSPORT_IDENTITY_REQUIRED: 401,
          }[error?.code] ?? 503);
        res.writeHead(status, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        res.end(JSON.stringify({ error: { code: status >= 500 ? 'authorization_unavailable' : 'authorization_rejected' } }));
      } else {
        res.destroy();
      }
    } finally {
      rawBody?.fill(0);
    }
  };

  return createHttpsServer({
    ...tlsOptions,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
  }, handler);
}


/** Refuse startup unless all durable and cryptographic dependencies are healthy. */
export async function assertDiiMasAuthorizationRuntimeHealthy(runtime) {
  if (!runtime || typeof runtime.healthCheck !== 'function') {
    throw new TypeError('A DII MAS authorization runtime health check is required.');
  }
  let healthy = false;
  try {
    healthy = await runtime.healthCheck() === true;
  } catch {
    // Do not expose provider, database, certificate or key-store failure details.
    healthy = false;
  }
  if (!healthy) {
    throw new Error('MAS authorization trust or PostgreSQL dependency health check failed.');
  }
  return true;
}
