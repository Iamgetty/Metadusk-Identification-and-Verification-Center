const AUTHORITY_PATH = '/internal/dii-state-authority/v1/dii/portable-identity/';
const SYSTEM_NONCE_TENANT = 'dii.mas.service';

function assertEndpoint(value) {
  let url;
  try { url = new URL(value); } catch { throw new TypeError('DII state-authority endpoint is invalid.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      url.pathname !== '/' && url.pathname !== '') {
    throw new TypeError('DII state-authority endpoint must be an HTTPS origin.');
  }
  return url.origin;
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
    const response = await fetchImpl(new URL(AUTHORITY_PATH + operation, origin), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + serviceToken,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body: JSON.stringify(input),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('DII state authority is unavailable.');
    }
    return assertEnvelope(await response.json());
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
      return call('healthCheck', { tenantId: SYSTEM_NONCE_TENANT });
    },
  });
}
