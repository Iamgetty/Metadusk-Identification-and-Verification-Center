import { loadDiiStateAuthorityToken } from './dii-state-authority-credentials.mjs';

export async function qualifyAuditWitness({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const endpointValue = env.IDENTITY_DII_STATE_AUTHORITY_URL;
  let token;
  try { token = loadDiiStateAuthorityToken(env); } catch { return false; }
  const tenantId = env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID;
  if (typeof endpointValue !== 'string' || typeof tenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) return false;

  let endpoint;
  try { endpoint = new URL(endpointValue); } catch { return false; }
  if (endpoint.protocol !== 'https:' || endpoint.origin !== 'https://metadusk-dii-edge.metadusk.workers.dev' ||
      endpoint.username || endpoint.password || endpoint.search || endpoint.hash) return false;

  try {
    const url = new URL('/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState', endpoint);
    const response = await fetchImpl(url, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body: JSON.stringify({ tenantId }),
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) { await response.body?.cancel(); return false; }
    const declared = response.headers?.get?.('content-length');
    if (declared && (!/^\d+$/.test(declared) || Number(declared) > 8192)) {
      await response.body?.cancel();
      return false;
    }
    const reader = response.body?.getReader();
    if (!reader) return false;
    const chunks = [];
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > 8192) { await reader.cancel(); return false; }
        chunks.push(value);
      }
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      let envelope;
      try { envelope = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
      catch { return false; }
      const guarantees = envelope?.result?.guarantees;
      return envelope?.ok === true &&
        guarantees?.signerRuntime === true &&
        guarantees?.independentWitness === true &&
        guarantees?.witnessTenantIsolation === true &&
        guarantees?.immutableArchive === true &&
        guarantees?.encryptedArchive === true &&
        guarantees?.pointInTimeRecovery === true &&
        guarantees?.archiveConsistent === true;
    } finally {
      for (const chunk of chunks) chunk.fill(0);
      try { reader.releaseLock(); } catch {}
    }
  } catch { return false; }
}

