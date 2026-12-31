import { createServer as createHttpsServer } from 'node:https';
import { DiiMasRegistrationHttpAdapter } from './dii-mas-registration-http-adapter.mjs';
import { assertNoDuplicateDiiMasSecurityHeaders } from './dii-mas-http-header-policy.mjs';
import { createDiiMasNodeServiceChannel } from './dii-mas-node-service-channel.mjs';

/**
 * Explicit DII composition root for the authenticated MAS registration endpoint.
 * The caller must provide the existing DII registration service, trusted
 * certificate/key authorities, a tenant/client operation authorizer and a
 * durable replay ledger backed by the already-selected identity authority.
 * No fallback or new storage is created.
 */
export function createDiiMasRegistrationHttpRuntime({
  registrationService,
  subjectResolutionService,
  subjectReferenceStatusService,
  expectedAuthority,
  resolvePeerCertificate,
  resolveMasPublicKey,
  diiSigningKeyProvider,
  authorizeOperation,
  freshness,
  now,
} = {}) {
  if (typeof registrationService?.consumeServiceNonce !== 'function') {
    throw new TypeError('DII registration authority must provide durable service-nonce consumption.');
  }
  const replayLedger = { consume: command => registrationService.consumeServiceNonce(command) };
  const serviceChannel = createDiiMasNodeServiceChannel({
    expectedAuthority,
    resolvePeerCertificate,
    resolveMasPublicKey,
    replayLedger,
    diiSigningKeyProvider,
    authorizeOperation,
    ...(freshness ? { freshness } : {}),
    ...(now ? { now } : {}),
  });
  const adapter = new DiiMasRegistrationHttpAdapter({ registrationService, subjectResolutionService, subjectReferenceStatusService, serviceChannel });
  return Object.freeze({ adapter, serviceChannel });
}

/**
 * Read a bounded request body and erase temporary chunk copies on every path.
 * The returned buffer is the sole body copy retained by the caller.
 */
export async function readBoundedDiiMasRequestBody(req, maxBodyBytes = 16 * 1024) {
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBodyBytes) {
        throw Object.assign(new Error('Request body is too large.'), { status: 413 });
      }
      chunks.push(Buffer.from(chunk));
    }
    if (!size) throw Object.assign(new Error('Request body is required.'), { status: 400 });
    return Buffer.concat(chunks, size);
  } finally {
    for (const part of chunks) part.fill(0);
  }
}

/**
 * Dedicated internal HTTPS listener for MAS only. It is deliberately separate
 * from DII's public identity HTTP listener so client-certificate requirements
 * cannot break browser/user traffic. The TLS stack validates the client chain;
 * the adapter additionally maps the peer certificate to the MAS service identity.
 */
export function createDiiMasRegistrationHttpServer({
  adapter,
  tlsOptions,
  maxBodyBytes = 16 * 1024,
} = {}) {
  if (!adapter || typeof adapter.authenticateTransport !== 'function' ||
      typeof adapter.verifySignedRequest !== 'function' ||
      typeof adapter.registerIdentity !== 'function' ||
      typeof adapter.signResponse !== 'function') {
    throw new TypeError('A complete authenticated DII registration adapter is required.');
  }
  if (!tlsOptions?.key || !tlsOptions?.cert || !tlsOptions?.ca) {
    throw new TypeError('Dedicated DII MAS listener requires server key, certificate and client CA.');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > 16 * 1024) {
    throw new TypeError('DII MAS request body limit is invalid.');
  }
  const handler = async (req, res) => {
    const route = req.method === 'POST' && req.url === '/v1/mas/identities' ? 'registration'
      : req.method === 'POST' && req.url === '/v1/mas/subjects/resolve' ? 'subject-resolution'
        : req.method === 'POST' && req.url === '/v1/mas/subjects/status' ? 'subject-reference-status' : null;
    if (!route ||
        (route === 'subject-resolution' && !adapter.subjectResolutionService) ||
        (route === 'subject-reference-status' && !adapter.subjectReferenceStatusService)) {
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
      await adapter.authenticateTransport(requestContext);
      assertNoDuplicateDiiMasSecurityHeaders(requestContext.rawHeaders);
      const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
      if (contentType !== 'application/json' && contentType !== 'application/json; charset=utf-8') {
        throw Object.assign(new Error('A JSON request body is required.'), { status: 415 });
      }
      rawBody = await readBoundedDiiMasRequestBody(req, maxBodyBytes);
      const trustedCaller = await adapter.verifySignedRequest({ requestContext, rawBody });
      let request;
      try {
        request = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBody));
      } catch {
        throw Object.assign(new Error('Request body must be valid JSON.'), { status: 400 });
      }
      const result = route === 'registration'
        ? await adapter.registerIdentity({ trustedCaller, request })
        : route === 'subject-resolution'
          ? await adapter.resolveSubject({ trustedCaller, request })
          : await adapter.resolveSubjectReference({ trustedCaller, request });
      const status = route === 'registration'
        ? result.status === 'created' ? 201
          : result.status === 'already_processed' ? 200
            : result.status === 'conflict' ? 409
              : result.status === 'rejected' ? 400 : null
        : result.status === 'active' ? 200
          : result.status === 'disabled' ? 403
            : result.status === 'not_found' ? 404
              : result.status === 'ambiguous' ? 409 : null;
      if (status === null) throw new Error('DII MAS service result is invalid.');
      const body = Buffer.from(JSON.stringify(route === 'registration'
        ? { registration: result }
        : route === 'subject-resolution' ? { resolution: result } : { subjectReference: result }), 'utf8');
      const signedHeaders = await adapter.signResponse({ requestContext, status, body });
      res.writeHead(status, {
        ...signedHeaders,
        'content-length': body.length,
        'x-content-type-options': 'nosniff',
      });
      res.end(body);
    } catch (error) {
      if (!res.headersSent) {
        const status = Number.isInteger(error?.status) ? error.status
          : error?.code === 'DII_SERVICE_AUTH_REQUIRED' ? 401
            : ['INVALID_DII_REGISTRATION_REQUEST', 'INVALID_DII_SUBJECT_REFERENCE_STATUS_REQUEST'].includes(error?.code) ? 400 : 503;
        res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
        res.end(JSON.stringify({ error: { code: route === 'subject-reference-status'
          ? status >= 500 ? 'subject_reference_status_unavailable' : 'subject_reference_status_rejected'
          : status >= 500 ? 'registration_unavailable' : 'registration_rejected' } }));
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
