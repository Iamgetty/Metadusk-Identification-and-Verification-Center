function equal(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return diff === 0;
}
const json = (value, status = 200) => Response.json(value, {
  status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});

const UPSTREAM_DIAGNOSTICS = new Set([
  'native_binding_missing', 'native_http_401', 'native_http_403', 'native_http_404',
  'native_http_5xx', 'native_invalid_content_type', 'native_response_oversized',
  'native_upstream_error', 'kms_configuration_missing', 'kms_configuration_invalid',
  'kms_http_401', 'kms_http_403', 'kms_http_404', 'kms_http_5xx',
  'kms_invalid_content_type', 'kms_response_oversized', 'kms_provider_mismatch',
  'kms_keyset_invalid', 'kms_signature_invalid', 'kms_upstream_error',
  'kms_health_transport_error', 'kms_keys_transport_error', 'kms_sign_transport_error',
  'kms_health_transport_timeout_error', 'kms_health_transport_network_error', 'kms_health_transport_unknown_error',
  'kms_keys_transport_timeout_error', 'kms_keys_transport_network_error', 'kms_keys_transport_unknown_error',
  'kms_sign_transport_timeout_error', 'kms_sign_transport_network_error', 'kms_sign_transport_unknown_error',
  'qualification_auth_rejected', 'qualification_configuration_invalid',
  'signer_transport_error', 'signer_response_invalid', 'signer_response_oversized',
  'signer_response_read_error', 'signer_upstream_unclassified',
  'signer_key_discovery_invalid', 'signer_signature_invalid',
  'signer_qualification_internal_error',
]);
const AUTHORITY_ERROR_CODES = new Set([
  'AUTHORITY_UNAVAILABLE', 'BODY_TOO_LARGE', 'INVALID_JSON', 'INVALID_REQUEST',
  'METHOD_NOT_ALLOWED', 'NOT_FOUND', 'SERVICE_AUTH_NOT_CONFIGURED',
  'SIGNER_QUALIFICATION_FAILED', 'UNAUTHORIZED', 'UNSUPPORTED_MEDIA_TYPE',
]);
const MAX_AUTHORITY_RESPONSE_BYTES = 16384;

async function readAuthorityJson(response) {
  const invalid = () => new Error('AUTHORITY_INVALID_RESPONSE_' + response.status);
  const oversized = () => new Error('AUTHORITY_RESPONSE_TOO_LARGE_' + response.status);
  const contentType = response.headers.get('content-type') || '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    await response.body?.cancel();
    throw invalid();
  }
  const declared = response.headers.get('content-length');
  if (declared && !/^\d+$/.test(declared)) {
    await response.body?.cancel();
    throw invalid();
  }
  if (declared && Number(declared) > MAX_AUTHORITY_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw oversized();
  }
  const reader = response.body?.getReader();
  if (!reader) throw invalid();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_AUTHORITY_RESPONSE_BYTES) {
        try { await reader.cancel(); } catch {}
        throw oversized();
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw invalid();
    } finally {
      bytes.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}

async function authority(env, path, method = 'GET', body) {
  const response = await env.DII_STATE_AUTHORITY.fetch(new Request('https://dii-isolated.internal' + path, {
    method,
    headers: {
      authorization: 'Bearer ' + env.DII_STATE_AUTHORITY_TOKEN,
      ...(body ? { 'content-type': 'application/json' } : {}),
      'cache-control': 'no-store',
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    redirect: 'manual',
  }));
  const value = await readAuthorityJson(response);
  if (!response.ok || value?.ok !== true) {
    const code = typeof value?.error === 'string' && AUTHORITY_ERROR_CODES.has(value.error)
      ? value.error : 'UNSPECIFIED';
    const upstreamDiagnostic = typeof value?.diagnostic === 'string' &&
      UPSTREAM_DIAGNOSTICS.has(value.diagnostic) ? '_' + value.diagnostic.toUpperCase() : '';
    throw new Error('AUTHORITY_HTTP_' + response.status + '_' + code + upstreamDiagnostic);
  }
  return value.result;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/run' || url.search || request.method !== 'POST') {
      return json({ ok: false, error: 'NOT_FOUND' }, 404);
    }
    if (!equal(request.headers.get('authorization') || '', 'Bearer ' + env.PROBE_TOKEN)) {
      return json({ ok: false, error: 'UNAUTHORIZED' }, 401);
    }
    if (!env.DII_STATE_AUTHORITY_TOKEN || !env.PROBE_TOKEN) {
      return json({ ok: false, error: 'PROBE_NOT_CONFIGURED' }, 503);
    }
    let stage = 'signer';
    const diagnostics = { signerReady: false, witnessReady: false, syntheticReceiptAppended: false, syntheticReceiptVerified: false };
    try {
      const signer = await authority(env, '/internal/qualification/signer');
      const signerReady = signer?.status === 'ready' &&
        signer.signatureVerified === true &&
        typeof signer.activeKid === 'string' &&
        Array.isArray(signer.keyIds) && signer.keyIds.includes(signer.activeKid);

      diagnostics.signerReady = signerReady;
      if (!signerReady) throw new Error('SIGNER_NOT_READY');
      stage = 'witness_health';
      const tenantId = 'dii-qualification-' + crypto.randomUUID();
      const health = await authority(env, '/v1/dii/portable-identity/healthCheck', 'POST', { tenantId });
      const guarantees = health?.guarantees || {};
      const witnessReady = guarantees.independentWitness === true &&
        guarantees.witnessTenantIsolation === true &&
        guarantees.immutableArchive === true &&
        guarantees.encryptedArchive === true &&
        guarantees.pointInTimeRecovery === true &&
        guarantees.archiveConsistent === true;

      diagnostics.witnessReady = witnessReady;
      if (!witnessReady) throw new Error('WITNESS_NOT_READY');
      stage = 'append_audit';
      const appended = await authority(env, '/v1/dii/portable-identity/appendAuditEvent', 'POST', {
        tenantId,
        eventType: 'dii.qualification.synthetic',
        subject: 'synthetic-qualification-only',
        idempotencyKey: 'dii-qualification-' + crypto.randomUUID(),
      });
      if (typeof appended?.receiptId !== 'string' || !appended.receiptId) {
        throw new Error('SYNTHETIC_AUDIT_APPEND_FAILED');
      }
      diagnostics.syntheticReceiptAppended = true;
      stage = 'verify_audit';
      const verified = await authority(env, '/v1/dii/portable-identity/verifyAuditHistory', 'POST', {
        tenantId, receiptId: appended.receiptId,
      });
      const receiptVerified = verified?.proof?.receiptId === appended.receiptId &&
        verified?.inclusionProof?.leaf?.receiptId === appended.receiptId &&
        verified?.checkpoint?.tenantId === tenantId;
      diagnostics.syntheticReceiptVerified = receiptVerified;

      return json({
        ok: signerReady && witnessReady && receiptVerified,
        results: { signerReady, witnessReady, syntheticReceiptAppended: true, syntheticReceiptVerified: receiptVerified },
        healthStatus: typeof health?.status === 'string' ? health.status : 'unknown',
      }, signerReady && witnessReady && receiptVerified ? 200 : 503);
    } catch (error) {
      const message = typeof error?.message === 'string' ? error.message : '';
      const safeError = /^(?:AUTHORITY_INVALID_RESPONSE_\d{3}|AUTHORITY_RESPONSE_TOO_LARGE_\d{3}|AUTHORITY_HTTP_\d{3}_[A-Z0-9_]{1,64}|SYNTHETIC_AUDIT_APPEND_FAILED|SIGNER_NOT_READY|WITNESS_NOT_READY)$/.test(message)
        ? message : 'UNEXPECTED';
      return json({ ok: false, error: 'QUALIFICATION_FAILED', stage, diagnostic: safeError, results: diagnostics }, 503);
    }
  },
};
