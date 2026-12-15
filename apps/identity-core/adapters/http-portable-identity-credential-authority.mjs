import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
} from '../src/portable-identity-credential-authority-contract.mjs';

function configuration(env) {
  let endpoint;
  try { endpoint = new URL(env.IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL ?? ''); }
  catch { throw new TypeError('IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL must be a valid HTTPS URL.'); }
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password ||
      endpoint.search || endpoint.hash) {
    throw new TypeError('Portable credential authority must use HTTPS without URL credentials, query or fragment.');
  }
  const token = env.IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096) {
    throw new TypeError('IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN must be supplied by the secret manager.');
  }
  return { endpoint, token };
}

export function createHttpPortableIdentityCredentialAuthority({
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const { endpoint, token } = configuration(env);
  if (typeof fetchImpl !== 'function') throw new TypeError('A Fetch-compatible transport is required.');

  const call = async (operation, input = {}) => {
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        (operation !== 'healthCheck' &&
          (typeof input.tenantId !== 'string' || !input.tenantId.trim()))) {
      throw new TypeError('A tenant-scoped portable authority request is required.');
    }
    const headers = {
      authorization: 'Bearer ' + token,
      'content-type': 'application/json',
      accept: 'application/json',
      'cache-control': 'no-store',
    };
    if (typeof input.idempotencyKey === 'string') headers['idempotency-key'] = input.idempotencyKey;
    let response;
    try {
      response = await fetchImpl(new URL('/v1/dii/portable-identity/' + operation, endpoint), {
        method: 'POST',
        headers,
        body: JSON.stringify(input),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
    } catch {
      throw new Error('Portable credential state authority is unavailable.');
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Portable credential state authority rejected the request.');
    }
    const length = response.headers.get('content-length');
    if (length && (!/^\d+$/.test(length) || Number(length) > 524288)) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Portable credential state authority response exceeded the permitted size.');
    }
    const reader = response.body?.getReader();
    if (!reader) throw new Error('Portable credential state authority returned no response body.');
    const chunks = [];
    let size = 0, complete = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) { complete = true; break; }
        size += value.byteLength;
        if (size > 524288) {
          value.fill(0);
          throw new Error('Portable credential state authority response exceeded the permitted size.');
        }
        chunks.push(value);
      }
      const bytes = Buffer.concat(chunks.map(chunk => Buffer.from(chunk)), size);
      try {
        const payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
            payload.ok !== true || !Object.hasOwn(payload, 'result')) {
          throw new Error('Portable credential state authority returned an invalid response envelope.');
        }
        return payload.result;
      } finally { bytes.fill(0); }
    } finally {
      if (!complete) try { await reader.cancel(); } catch {}
      for (const chunk of chunks) chunk.fill(0);
      try { reader.releaseLock(); } catch {}
    }
  };

  let qualified = false;
  const declaredGuarantees = Object.freeze(Object.fromEntries(
    PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.map(name => [name, true]),
  ));
  const provider = {
    contractVersion: PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
    // The production guarantee declaration becomes visible only after the
    // remote readiness endpoint has confirmed the complete contract profile.
    get guarantees() { return qualified ? declaredGuarantees : Object.freeze({}); },
  };
  for (const operation of PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS) {
    if (operation === 'healthCheck') continue;
    provider[operation] = input => call(operation, input);
  }
  provider.healthCheck = async ({ tenantId } = {}) => {
    try {
      const result = await call('healthCheck', { tenantId });
      qualified = Boolean(result && result.status === 'ready' &&
        result.contractVersion === PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION &&
        PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.every(name => result.guarantees?.[name] === true));
      return qualified;
    } catch { qualified = false; return false; }
  };
  provider.close = async () => {};
  return Object.freeze(provider);
}

export default createHttpPortableIdentityCredentialAuthority;
