function config(env) {
  let endpoint;
  try { endpoint = new URL(env.IDENTITY_PORTABLE_AUDIT_WITNESS_URL ?? ''); }
  catch { throw new TypeError('IDENTITY_PORTABLE_AUDIT_WITNESS_URL must be a valid HTTPS URL.'); }
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new TypeError('Audit witness endpoint must use HTTPS without URL credentials, query or fragment.');
  }
  const token = env.IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096) {
    throw new TypeError('IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN must be supplied by a secret manager.');
  }
  return { endpoint, token };
}

/** HTTPS adapter for an independently operated monotonic audit witness. */
export function createHttpPortableAuditCheckpointWitness({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const { endpoint, token } = config(env);
  if (typeof fetchImpl !== 'function') throw new TypeError('A Fetch-compatible transport is required.');

  async function call(operation, input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        typeof input.tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.tenantId)) {
      throw new TypeError('A valid tenant-scoped audit witness request is required.');
    }
    let response;
    try {
      response = await fetchImpl(new URL('/v1/dii/audit-witness/' + operation, endpoint), {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + token,
          'content-type': 'application/json',
          accept: 'application/json',
          'cache-control': 'no-store',
          ...(typeof input.idempotencyKey === 'string' ? { 'idempotency-key': input.idempotencyKey } : {}),
        },
        body: JSON.stringify(input),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
    } catch {
      throw new Error('Independent audit checkpoint witness is unavailable.');
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Independent audit checkpoint witness rejected the request.');
    }
    const length = response.headers.get('content-length');
    if (length && (!/^\d+$/.test(length) || Number(length) > 65536)) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Audit witness response exceeded the permitted size.');
    }
    const reader = response.body?.getReader();
    if (!reader) throw new Error('Audit witness returned no response body.');
    const chunks = [];
    let size = 0, complete = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) { complete = true; break; }
        size += value.byteLength;
        if (size > 65536) {
          value.fill(0);
          throw new Error('Audit witness response exceeded the permitted size.');
        }
        chunks.push(value);
      }
      const bytes = Buffer.concat(chunks.map(chunk => Buffer.from(chunk)), size);
      try {
        const payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
            payload.ok !== true || !Object.hasOwn(payload, 'result')) {
          throw new Error('Audit witness returned an invalid response envelope.');
        }
        return payload.result;
      } finally { bytes.fill(0); }
    } finally {
      if (!complete) try { await reader.cancel(); } catch {}
      for (const chunk of chunks) chunk.fill(0);
      try { reader.releaseLock(); } catch {}
    }
  }

  return Object.freeze({
    read: ({ tenantId }) => call('read', { tenantId }),
    advance: ({ tenantId, expectedTreeSize, expectedRootHash, checkpoint, consistencyPath }) =>
      call('advance', { tenantId, expectedTreeSize, expectedRootHash, checkpoint, consistencyPath }),
    healthCheck: async ({ tenantId }) => {
      const result = await call('health', { tenantId });
      return result?.status === 'ready' && result?.atomicCompareAndSet === true &&
        result?.tenantIsolation === true && result?.durable === true;
    },
  });
}
