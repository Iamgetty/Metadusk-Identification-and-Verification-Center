const AUTHORITY_PATH = '/internal/dii-state-authority/v1/dii/identity-state/';
const SYSTEM_NONCE_TENANT = 'dii.mas.service';
const MAX_REQUEST_BYTES = 32768;

function assertEndpoint(value) {
  let url;
  try { url = new URL(value); } catch { throw new TypeError('DII state-authority endpoint is invalid.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      url.pathname !== '/' && url.pathname !== '') {
    throw new TypeError('DII state-authority endpoint must be an HTTPS origin.');
  }
  return url.origin;
}

async function readBoundedJsonResponse(response, maxBytes = 65536) {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|$)/i.test(contentType)) {
    await response.body?.cancel();
    throw new Error('DII state authority returned an invalid response content type.');
  }
  const declared = response.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    await response.body?.cancel();
    throw new Error('DII state authority response exceeded its size limit.');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('DII state authority returned an empty response.');
  const chunks = [];
  let size = 0;
  let complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) { complete = true; break; }
      size += value.byteLength;
      if (size > maxBytes) {
        value.fill(0);
        throw new Error('DII state authority response exceeded its size limit.');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new Error('DII state authority returned invalid JSON.');
    } finally {
      bytes.fill(0);
    }
  } finally {
    if (!complete) {
      try { await reader.cancel(); } catch {}
    }
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}

function assertEnvelope(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      value.ok !== true || !Object.hasOwn(value, 'result')) {
    throw new Error('DII state authority returned an invalid response.');
  }
  return value.result;
}

/**
 * Node adapter for the existing DII State Authority Worker.
 * It creates no local state and never accepts caller-controlled URLs or paths.
 * The bearer token is DII-internal service authentication; MAS still uses the
 * separate mTLS + RFC 9421 channel to the DII registration HTTPS listener.
 */
export function createDiiMasStateAuthorityRepository({
  endpoint,
  serviceToken,
  fetchImpl = globalThis.fetch,
  timeoutMs = 5000,
} = {}) {
  const origin = assertEndpoint(endpoint);
  if (typeof serviceToken !== 'string' || serviceToken.length < 32 || serviceToken.length > 4096) {
    throw new TypeError('DII state-authority service token is invalid.');
  }
  if (typeof fetchImpl !== 'function' || !Number.isInteger(timeoutMs) ||
      timeoutMs < 100 || timeoutMs > 15000) {
    throw new TypeError('DII state-authority transport configuration is invalid.');
  }

  async function call(operation, input) {
    let body;
    try { body = JSON.stringify(input); }
    catch { throw new TypeError('DII state-authority request is not serializable.'); }
    if (typeof body !== 'string' || new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
      throw new TypeError('DII state-authority request exceeded its size limit.');
    }
    const response = await fetchImpl(new URL(AUTHORITY_PATH + operation, origin), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + serviceToken,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('DII state authority is unavailable.');
    }
    return assertEnvelope(await readBoundedJsonResponse(response));
  }

  return Object.freeze({
    async registerOrRecover(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw new TypeError('DII MAS registration repository input is invalid.');
      }
      const result = await call('registerMasIdentity', input);
      if (!result || result.tenantId !== input.tenantId ||
          result.clientId !== input.clientId ||
          result.registrationRequestRef !== input.registrationRequestRef ||
          !['created', 'already_processed', 'conflict', 'rejected'].includes(result.status)) {
        throw new Error('DII state authority registration result is invalid.');
      }
      if (result.status === 'created' || result.status === 'already_processed') {
        if (typeof result.principalRef !== 'string' || typeof result.subjectRef !== 'string') {
          throw new Error('DII state authority identity references are invalid.');
        }
      }
      return Object.freeze({
        tenantId: result.tenantId,
        clientId: result.clientId,
        registrationRequestRef: result.registrationRequestRef,
        status: result.status,
        ...(result.principalRef ? { principalRef: result.principalRef } : {}),
        ...(result.subjectRef ? { subjectRef: result.subjectRef } : {}),
      });
    },

    async resolvePrincipalReference(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some(key => !['tenantId','principalType','principalRef','clientId'].includes(key)) ||
          typeof input.tenantId !== 'string' || input.tenantId.length < 1 || input.tenantId.length > 128 ||
          typeof input.clientId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.clientId) ||
          typeof input.principalRef !== 'string' || !/^dii_prn_[A-Za-z0-9_-]{32,128}$/.test(input.principalRef) ||
          !['person','service','organisation'].includes(input.principalType)) {
        throw new TypeError('DII state-authority subject-resolution input is invalid.');
      }
      const result = await call('resolveMasIdentity', input);
      if (!result || result.tenantId !== input.tenantId ||
          result.clientId !== input.clientId || result.principalType !== input.principalType ||
          result.principalRef !== input.principalRef ||
          !['active','disabled','not_found','ambiguous'].includes(result.status)) {
        throw new Error('DII state-authority subject-resolution result is invalid.');
      }
      if (result.status === 'active') {
        if (typeof result.subjectRef !== 'string' || result.subjectRef.length < 1 || result.subjectRef.length > 512) {
          throw new Error('DII state-authority subject reference is invalid.');
        }
        return Object.freeze({
          tenantId: result.tenantId, principalType: result.principalType,
          principalRef: result.principalRef, clientId: result.clientId,
          status: 'active', subjectRef: result.subjectRef,
        });
      }
      if (Object.hasOwn(result, 'subjectRef')) {
        throw new Error('Inactive DII state-authority resolution must not disclose a subject reference.');
      }
      return Object.freeze({
        tenantId: result.tenantId, principalType: result.principalType,
        principalRef: result.principalRef, clientId: result.clientId,
        status: result.status,
      });
    },

    async consumeServiceNonce(command) {
      if (!command || typeof command !== 'object' || Array.isArray(command)) {
        throw new TypeError('DII MAS service-nonce command is invalid.');
      }
      const result = await call('consumeMasServiceNonce', {
        tenantId: SYSTEM_NONCE_TENANT,
        scope: command.scope,
        keyId: command.keyId,
        nonce: command.nonce,
        expiresAt: command.expiresAt,
        correlationId: command.correlationId,
      });
      if (!result || typeof result.consumed !== 'boolean') {
        throw new Error('DII state authority nonce result is invalid.');
      }
      return result.consumed;
    },

    async healthCheck() {
      return call('healthCheckDiiIdentityState', { tenantId: SYSTEM_NONCE_TENANT });
    },
  });
}
