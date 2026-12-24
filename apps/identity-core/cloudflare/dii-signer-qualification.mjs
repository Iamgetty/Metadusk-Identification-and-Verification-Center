const encoder = new TextEncoder();
const SIGNER_BASE = 'https://metadusk-dii-signer/internal/signing/v1';

const encodeBase64Url = value => {
  const bytes = typeof value === 'string' ? encoder.encode(value) : value;
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};

function decodeBase64Url(value, expectedBytes) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    return bytes.length === expectedBytes && encodeBase64Url(bytes) === value ? bytes : null;
  } catch {
    return null;
  }
}

async function readJson(response, maxBytes = 8192) {
  const upstreamFailed = !response.ok;
  const contentType = response.headers.get('content-type') || '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) throw new Error('SIGNER_RESPONSE_INVALID');
  const declared = response.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    await response.body?.cancel();
    throw new Error('SIGNER_RESPONSE_TOO_LARGE');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('SIGNER_RESPONSE_INVALID');
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new Error('SIGNER_RESPONSE_TOO_LARGE');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    let payload;
    try {
      payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new Error('SIGNER_RESPONSE_INVALID');
    } finally {
      bytes.fill(0);
    }
    if (upstreamFailed) {
      const allowed = ['native_binding_missing', 'native_http_401', 'native_http_403',
        'native_http_404', 'native_http_5xx', 'native_invalid_content_type',
        'native_response_oversized', 'native_upstream_error', 'kms_configuration_missing',
        'kms_configuration_invalid', 'kms_http_401', 'kms_http_403', 'kms_http_404',
        'kms_http_5xx', 'kms_invalid_content_type', 'kms_response_oversized',
        'kms_provider_mismatch', 'kms_keyset_invalid', 'kms_signature_invalid',
        'kms_upstream_error', 'kms_health_transport_error', 'kms_keys_transport_error',
        'kms_sign_transport_error',
  'kms_sign_transport_unknown_error',
  'kms_sign_transport_network_error',
  'kms_sign_transport_timeout_error',
  'kms_keys_transport_unknown_error',
  'kms_keys_transport_network_error',
  'kms_keys_transport_timeout_error',
  'kms_health_transport_unknown_error',
  'kms_health_transport_network_error',
  'kms_health_transport_timeout_error',
        'kms_sign_transport_unknown_error',
        'kms_sign_transport_network_error',
        'kms_sign_transport_timeout_error',
        'kms_keys_transport_unknown_error',
        'kms_keys_transport_network_error',
        'kms_keys_transport_timeout_error',
        'kms_health_transport_unknown_error',
        'kms_health_transport_network_error',
        'kms_health_transport_timeout_error', 'qualification_auth_rejected',
        'qualification_configuration_invalid'];
      const diagnostic = payload && typeof payload.diagnostic === 'string' && allowed.includes(payload.diagnostic)
        ? payload.diagnostic : null;
      throw new Error(diagnostic ? `SIGNER_DIAGNOSTIC_${diagnostic}` : 'SIGNER_UPSTREAM_UNAVAILABLE');
    }
    return payload;
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}


const QUALIFICATION_DIAGNOSTICS = new Set([
  'native_binding_missing', 'native_http_401', 'native_http_403', 'native_http_404',
  'native_http_5xx', 'native_invalid_content_type', 'native_response_oversized',
  'native_upstream_error', 'kms_configuration_missing', 'kms_configuration_invalid',
  'kms_http_401', 'kms_http_403', 'kms_http_404', 'kms_http_5xx',
  'kms_invalid_content_type', 'kms_response_oversized', 'kms_provider_mismatch',
  'kms_keyset_invalid', 'kms_signature_invalid', 'kms_upstream_error',
  'kms_health_transport_error', 'kms_keys_transport_error', 'kms_sign_transport_error',
  'qualification_auth_rejected', 'qualification_configuration_invalid',
  'signer_transport_error', 'signer_response_invalid', 'signer_response_oversized',
  'signer_response_read_error', 'signer_upstream_unclassified', 'signer_key_discovery_invalid',
  'signer_signature_invalid', 'signer_qualification_internal_error',
]);

function diagnosticError(code) {
  return new Error(`SIGNER_DIAGNOSTIC_${code}`);
}

function mapQualificationDiagnostic(error) {
  const message = typeof error?.message === 'string' ? error.message : '';
  const existing = message.match(/^SIGNER_DIAGNOSTIC_([a-z0-9_]+)$/);
  if (existing && QUALIFICATION_DIAGNOSTICS.has(existing[1])) return error;
  const mapped = {
    SIGNER_RESPONSE_INVALID: 'signer_response_invalid',
    SIGNER_RESPONSE_TOO_LARGE: 'signer_response_oversized',
    SIGNER_UPSTREAM_UNAVAILABLE: 'signer_upstream_unclassified',
    SIGNER_KEY_DISCOVERY_INVALID: 'signer_key_discovery_invalid',
    SIGNER_SIGNATURE_INVALID: 'signer_signature_invalid',
  }[message] || 'signer_qualification_internal_error';
  return diagnosticError(mapped);
}

async function signerRequest(env, path, method = 'GET', body) {
  const secret = env.DII_QUALIFICATION_SHARED_SECRET;
  if (!env.DII_SIGNER || typeof secret !== 'string' || secret.length < 32 || secret.length > 512) {
    throw new Error('SIGNER_DIAGNOSTIC_qualification_configuration_invalid');
  }
  const headers = { 'x-dii-qualification-authorization': secret, 'cache-control': 'no-store' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  let response;
  try {
    response = await env.DII_SIGNER.fetch(new Request(SIGNER_BASE + path, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    }));
  } catch (error) {
    const errorName = typeof error?.name === 'string' && /^[A-Za-z]{1,32}$/.test(error.name)
      ? error.name : 'UnknownError';
    const rawMessage = typeof error?.message === 'string' ? error.message : '';
    const errorMessage = rawMessage
      .replace(/https?:\/\/[^\s"'<>]+/gi, '[url]')
      .replace(/[A-Za-z0-9_-]{32,}/g, '[redacted]')
      .replace(/[\r\n\t]+/g, ' ')
      .slice(0, 160);
    console.warn('dii_signer_transport_failure', { errorName, errorMessage, path });
    throw diagnosticError('signer_transport_error');
  }
  try {
    return await readJson(response);
  } catch (error) {
    throw mapQualificationDiagnostic(error);
  }
}

function validPublicJwk(jwk, kid) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
      Object.keys(jwk).some(key => !['kty', 'crv', 'x', 'use', 'alg', 'kid'].includes(key)) ||
      jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' ||
      !decodeBase64Url(jwk.x, 32) || (jwk.kid !== undefined && jwk.kid !== kid) ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'EdDSA')) return false;
  return true;
}

export async function qualifyDiiSigner(env) {
  try {
  const [health, keySet] = await Promise.all([
    signerRequest(env, '/health'),
    signerRequest(env, '/keys'),
  ]);
  if (health?.status !== 'ready' || health.provider !== 'aws-kms' || typeof health.activeKid !== 'string' ||
      !/^[A-Za-z0-9._-]{1,128}$/.test(health.activeKid) ||
      !Array.isArray(health.keyIds) || health.keyIds.length < 1 || health.keyIds.length > 12 ||
      new Set(health.keyIds).size !== health.keyIds.length ||
      !health.keyIds.includes(health.activeKid) ||
      !Array.isArray(keySet?.keys) || keySet.keys.length !== health.keyIds.length) {
    throw new Error('SIGNER_KEY_DISCOVERY_INVALID');
  }

  const records = new Map();
  for (const item of keySet.keys) {
    if (!item || typeof item.kid !== 'string' || !health.keyIds.includes(item.kid) ||
        records.has(item.kid) || !validPublicJwk(item.publicJwk, item.kid)) {
      throw new Error('SIGNER_KEY_DISCOVERY_INVALID');
    }
    records.set(item.kid, item);
  }
  if (health.keyIds.some(kid => !records.has(kid))) throw new Error('SIGNER_KEY_DISCOVERY_INVALID');

  const nonce = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const header = encodeBase64Url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: health.activeKid }));
  const claims = encodeBase64Url(JSON.stringify({
    purpose: 'dii-read-only-signer-qualification',
    nonce,
  }));
  const signingInput = header + '.' + claims;
  const signed = await signerRequest(env, '/sign', 'POST', {
    kid: health.activeKid,
    signingInput,
  });
  if (signed?.kid !== health.activeKid) throw new Error('SIGNER_SIGNATURE_INVALID');
  const signature = decodeBase64Url(signed.signature, 64);
  if (!signature) throw new Error('SIGNER_SIGNATURE_INVALID');

  const publicKey = await crypto.subtle.importKey(
    'jwk', records.get(health.activeKid).publicJwk,
    { name: 'Ed25519' }, false, ['verify'],
  );
  const verified = await crypto.subtle.verify(
    { name: 'Ed25519' }, publicKey, signature, encoder.encode(signingInput),
  );
  if (!verified) throw new Error('SIGNER_SIGNATURE_INVALID');

  return {
    status: 'ready',
    activeKid: health.activeKid,
    keyIds: health.keyIds,
    signatureVerified: true,
    historicalKmsKeyContinuity: 'not_checked',
  };
  } catch (error) {
    throw mapQualificationDiagnostic(error);
  }
}
