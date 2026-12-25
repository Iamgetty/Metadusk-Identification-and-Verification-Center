const GROUPS = Object.freeze({
  applications: ['create', 'list', 'find', 'authenticate', 'rotate', 'revoke', 'updateScopes'],
  organisations: ['create', 'find', 'listForIdentity', 'membership', 'members', 'addMember', 'updateRole', 'removeMember'],
  serviceIdentities: ['create', 'find', 'authenticate', 'rotate', 'revoke', 'list', 'updateScopes'],
  federation: ['create', 'list', 'find', 'findByAudience', 'revoke'],
  oauthState: [
    'getConsent', 'saveConsent', 'createPending', 'consumePending',
    'createAuthorizationCode', 'redeemAuthorizationCode', 'recordIssuedToken',
    'isTokenRevoked', 'revokeToken', 'revokeConsent', 'getAuthorizationCodeChallenge',
    'createRefreshToken', 'rotateRefreshToken', 'revokeRefreshToken', 'listConsents',
    'saveOidcLoginState', 'consumeOidcLoginState', 'saveOidcSession', 'getOidcSession',
    'deleteOidcSession', 'saveOidcIdentity', 'getOidcIdentity',
  ],
});
const MAX_RESPONSE_BYTES = 1024 * 1024;
const fail = () => new Error('Customer metadata service is unavailable or returned an invalid response.');

async function readJson(response) {
  const contentType = response.headers?.get?.('content-type') ?? '';
  const length = response.headers?.get?.('content-length');
  if (!/^application\/json(?:\s*;|$)/i.test(contentType) ||
      (length !== null && length !== undefined && (!/^\d+$/.test(length) || Number(length) > MAX_RESPONSE_BYTES)) ||
      !response.body?.getReader) {
    await response.body?.cancel().catch(() => undefined);
    throw fail();
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        value.fill(0);
        await reader.cancel();
        throw fail();
      }
      chunks.push(Buffer.from(value));
      value.fill(0);
    }
    const payload = Buffer.concat(chunks, total);
    try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload)); }
    catch { throw fail(); }
    finally { payload.fill(0); }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch { /* stream already closed */ }
  }
}

function validateConfiguration(env) {
  let base;
  try { base = new URL(env.IDENTITY_CUSTOMER_METADATA_API_URL ?? ''); }
  catch { throw new TypeError('IDENTITY_CUSTOMER_METADATA_API_URL must be a valid HTTPS origin.'); }
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || base.pathname !== '/') {
    throw new TypeError('IDENTITY_CUSTOMER_METADATA_API_URL must be an HTTPS origin without credentials, path, query or fragment.');
  }
  const token = env.IDENTITY_CUSTOMER_METADATA_API_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096 || /[\r\n]/.test(token)) {
    throw new TypeError('IDENTITY_CUSTOMER_METADATA_API_TOKEN must be a protected token of at least 32 characters.');
  }
  return { base, token };
}

/**
 * Customer-hosted HTTP transport for the DII metadata contract.
 * The remote customer service owns all durable state and must enforce tenant
 * isolation, transactions, uniqueness, expiry and atomic single-use semantics.
 * This adapter has no local cache, retry queue or persistence fallback.
 */
export function createRemoteCustomerMetadataStore({ tenantId, env = process.env, fetchImpl = globalThis.fetch } = {}) {
  if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('A valid customer tenant identifier is required.');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  const { base, token } = validateConfiguration(env);

  const call = async (group, method, args) => {
    let response;
    try {
      const requestBody = JSON.stringify({ tenantId, args });
      if (Buffer.byteLength(requestBody, 'utf8') > MAX_RESPONSE_BYTES) throw fail();
      response = await fetchImpl(new URL('/v1/dii/metadata/' + group + '/' + method, base), {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + token,
          'content-type': 'application/json',
          accept: 'application/json',
          'cache-control': 'no-store',
        },
        body: requestBody,
        redirect: 'error',
        signal: AbortSignal.timeout(8000),
      });
    } catch { throw fail(); }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw fail();
    }
    const payload = await readJson(response);
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        payload.ok !== true || payload.tenantId !== tenantId || !Object.hasOwn(payload, 'result')) {
      throw fail();
    }
    const result = payload.result;
    if (group === 'oauthState' && method === 'isTokenRevoked' && typeof result !== 'boolean') throw fail();
    return result;
  };

  const provider = { contractVersion: '1.1.0' };
  for (const [group, methods] of Object.entries(GROUPS)) {
    provider[group] = Object.fromEntries(methods.map(method => [
      method,
      (...args) => {
        const context = args.pop();
        if (!context || context.tenantId !== tenantId) throw new TypeError('Customer metadata tenant context mismatch.');
        return call(group, method, args);
      },
    ]));
  }
  provider.oauthState.contractVersion = '1.2.0';
  provider.healthCheck = async context => {
    if (!context || context.tenantId !== tenantId) return false;
    let response;
    try {
      response = await fetchImpl(new URL('/v1/dii/metadata/system/health', base), {
        method: 'POST',
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', accept: 'application/json', 'cache-control': 'no-store' },
        body: JSON.stringify({ tenantId, args: [] }),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        return false;
      }
      const payload = await readJson(response);
      return payload?.ok === true && payload.tenantId === tenantId && payload.result?.status === 'ready';
    } catch { return false; }
  };
  provider.cleanupExpired = async context => {
    if (!context || context.tenantId !== tenantId) throw new TypeError('Customer metadata tenant context mismatch.');
    return call('maintenance', 'cleanupExpired', []);
  };
  return Object.freeze({
    ...provider,
    applications: Object.freeze(provider.applications),
    organisations: Object.freeze(provider.organisations),
    serviceIdentities: Object.freeze(provider.serviceIdentities),
    federation: Object.freeze(provider.federation),
    oauthState: Object.freeze(provider.oauthState),
  });
}
