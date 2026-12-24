const encoder = new TextEncoder();
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});
const b64url = bytes => {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('=', '').replaceAll('+', '-').replaceAll('/', '_');
};
function decode(value) {
  try {
    const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    return b64url(bytes) === value ? bytes : null;
  } catch { return null; }
}
const validKid = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value);
function validPublicJwk(jwk, kid) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
      Object.keys(jwk).some(key => !['kty', 'crv', 'x', 'use', 'alg', 'kid'].includes(key)) ||
      jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' ||
      typeof jwk.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'EdDSA') ||
      (jwk.kid !== undefined && jwk.kid !== kid)) return false;
  const raw = decode(jwk.x);
  return raw?.length === 32;
}
function validSigningInput(input, kid) {
  if (typeof input !== 'string' || input.length < 20 || input.length > 32768) return false;
  const parts = input.split('.');
  if (parts.length !== 2 || !parts.every(Boolean)) return false;
  try {
    const headerBytes = decode(parts[0]), claimsBytes = decode(parts[1]);
    if (!headerBytes || !claimsBytes) return false;
    const header = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(headerBytes));
    const claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(claimsBytes));
    return header?.alg === 'EdDSA' && header?.typ === 'JWT' && header?.kid === kid &&
      Object.keys(header).every(k => ['alg', 'typ', 'kid'].includes(k)) &&
      claims && typeof claims === 'object' && !Array.isArray(claims);
  } catch { return false; }
}
async function authorized(request, env, path) {
  const qualificationPaths = [
    '/internal/signing/v1/health',
    '/internal/signing/v1/keys',
    '/internal/signing/v1/sign',
  ];
  const qualificationSecrets = [env.DII_QUALIFICATION_SHARED_SECRET, env.DII_ISOLATED_QUALIFICATION_SHARED_SECRET]
    .filter(value => typeof value === 'string' && value.length >= 32 && value.length <= 512);
  const qualificationSupplied = request.headers.get('x-dii-qualification-authorization') || '';
  if (qualificationPaths.includes(path) && qualificationSupplied.length >= 32 && qualificationSupplied.length <= 512) {
    const suppliedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(qualificationSupplied)));
    for (const qualificationSecret of qualificationSecrets) {
      const expectedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(qualificationSecret)));
      let difference = 0;
      for (let i = 0; i < suppliedDigest.length; i++) difference |= suppliedDigest[i] ^ expectedDigest[i];
      expectedDigest.fill(0);
      if (difference === 0) { suppliedDigest.fill(0); return 'qualification'; }
    }
    suppliedDigest.fill(0);
  }
  const expectedSecrets = [env.DII_STATE_AUTHORITY_SHARED_SECRET, env.MDI_SIGNER_SHARED_SECRET, env.DII_ISOLATED_SIGNER_SHARED_SECRET]
    .filter(value => typeof value === 'string' && value.length >= 32 && value.length <= 512);
  const supplied = request.headers.get('x-mdi-signer-authorization') || '';
  if (supplied.length < 32 || supplied.length > 512) return false;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(supplied)));
  for (const expected of expectedSecrets) {
    const candidate = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(expected)));
    let difference = 0;
    for (let i = 0; i < digest.length; i++) difference |= digest[i] ^ candidate[i];
    if (difference === 0) return 'production';
  }
  return false;
}
function kmsBase(env) {
  if (typeof env.DII_KMS_SIGNER_URL !== 'string' ||
      typeof env.DII_KMS_SIGNER_AUTHORIZATION !== 'string' ||
      env.DII_KMS_SIGNER_AUTHORIZATION.length < 48 ||
      env.DII_KMS_SIGNER_AUTHORIZATION.length > 512) {
    throw Object.assign(new Error('KMS signer configuration missing'), { code: 'kms_configuration_missing' });
  }
  let base;
  try { base = new URL(env.DII_KMS_SIGNER_URL); } catch {
    throw Object.assign(new Error('KMS signer URL invalid'), { code: 'kms_configuration_invalid' });
  }
  if (base.protocol !== 'https:' || base.hostname !== 'xia3xt1i1j.execute-api.eu-north-1.amazonaws.com' ||
      base.username || base.password || base.pathname !== '/prod' || base.search || base.hash) {
    throw Object.assign(new Error('KMS signer URL invalid'), { code: 'kms_configuration_invalid' });
  }
  return base;
}
async function readBoundedJson(response, maximumBytes = 8192) {
  const contentType = response.headers.get('content-type') || '';
  const declared = response.headers.get('content-length');
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    await response.body?.cancel();
    throw Object.assign(new Error('KMS signer content type invalid'), { code: 'kms_invalid_content_type' });
  }
  if (declared !== null && declared !== undefined &&
      (!/^\d+$/.test(declared) || Number(declared) > maximumBytes)) {
    await response.body?.cancel();
    throw Object.assign(new Error('KMS signer response oversized'), { code: 'kms_response_oversized' });
  }
  const reader = response.body?.getReader();
  if (!reader) throw Object.assign(new Error('KMS signer response invalid'), { code: 'kms_invalid_content_type' });
  const chunks = [];
  let size = 0;
  let completed = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) { completed = true; break; }
      size += value.byteLength;
      if (size > maximumBytes) {
        value.fill(0);
        throw Object.assign(new Error('KMS signer response oversized'), { code: 'kms_response_oversized' });
      }
      chunks.push(value);
    }
    if (size === 0) throw Object.assign(new Error('KMS signer response empty'), { code: 'kms_invalid_content_type' });
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw Object.assign(new Error('KMS signer response invalid'), { code: 'kms_invalid_content_type' });
    } finally { bytes.fill(0); }
  } finally {
    if (!completed) { try { await reader.cancel(); } catch {} }
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}
async function kmsRequest(env, path, method = 'GET', body, fetchImpl = globalThis.fetch) {
  const base = kmsBase(env);
  if (typeof fetchImpl !== 'function') {
    throw Object.assign(new Error('KMS signer fetch unavailable'), { code: 'kms_upstream_error' });
  }
  const url = new URL(base.pathname + path, base.origin);
  let response;
  try {
    response = await fetchImpl(url, {
      method,
      headers: {
        'x-dii-kms-signer-authorization': env.DII_KMS_SIGNER_AUTHORIZATION,
        'cache-control': 'no-store',
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      redirect: 'error',
      signal: AbortSignal.timeout(9000),
    });
  } catch (error) {
    // Expose only a coarse, allowlisted transport class. Never forward fetch
    // messages, causes, URLs, or provider-specific error details.
    // Runtime fetch errors may expose a platform-specific cause code. Map only
    // known codes into stable categories; never log or return the raw code.
    const names = [error?.name, error?.cause?.name];
    const causeCodes = [error?.code, error?.cause?.code]
      .filter(value => typeof value === 'string')
      .map(value => value.toUpperCase());
    const timeoutCodes = new Set(['ETIMEDOUT', 'ESOCKETTIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT']);
    const dnsCodes = new Set(['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL']);
    const tlsCodes = new Set(['CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT',
      'ERR_TLS_CERT_ALTNAME_INVALID', 'ERR_SSL_PROTOCOL_ERROR', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']);
    const connectionCodes = new Set(['ECONNREFUSED', 'ECONNRESET', 'EHOSTUNREACH',
      'ENETUNREACH', 'EPIPE', 'UND_ERR_CONNECT', 'UND_ERR_SOCKET']);
    const transportClass = names.some(name => name === 'TimeoutError' || name === 'AbortError') ||
      causeCodes.some(code => timeoutCodes.has(code)) ? 'timeout' :
      causeCodes.some(code => dnsCodes.has(code)) ? 'dns' :
      causeCodes.some(code => tlsCodes.has(code)) ? 'tls' :
      causeCodes.some(code => connectionCodes.has(code)) ? 'connection' :
      names.some(name => name === 'TypeError' || name === 'ConnectTimeoutError' ||
        name === 'SocketError') ? 'network' : 'unknown';
    const endpoint = path.endsWith('/health') ? 'health' :
      path.endsWith('/keys') ? 'keys' : path.endsWith('/sign') ? 'sign' : 'upstream';
    const transportCode = endpoint === 'upstream' ? 'kms_upstream_error' :
      `kms_${endpoint}_transport_${transportClass}_error`;
    throw Object.assign(new Error('KMS signer unavailable'), { code: transportCode });
  }
  if (!response.ok) {
    await response.body?.cancel();
    const code = response.status === 401 || response.status === 403 || response.status === 404
      ? 'kms_http_' + response.status
      : response.status >= 500 ? 'kms_http_5xx' : 'kms_upstream_error';
    throw Object.assign(new Error('KMS signer rejected request'), { code });
  }
  return readBoundedJson(response);
}
function validateHealth(health) {
  if (health?.status !== 'ready' || health.provider !== 'aws-kms' ||
      !validKid(health.activeKid) || !Array.isArray(health.keyIds) ||
      health.keyIds.length < 1 || health.keyIds.length > 12 ||
      new Set(health.keyIds).size !== health.keyIds.length ||
      !health.keyIds.every(validKid) || !health.keyIds.includes(health.activeKid)) {
    throw Object.assign(new Error('KMS signer health metadata invalid'), { code: 'kms_provider_mismatch' });
  }
  return health;
}
function validateKeySet(keySet, expectedIds = undefined) {
  if (!Array.isArray(keySet?.keys) || keySet.keys.length < 1 || keySet.keys.length > 12 ||
      (expectedIds !== undefined && keySet.keys.length !== expectedIds.length)) {
    throw Object.assign(new Error('KMS signer key set invalid'), { code: 'kms_keyset_invalid' });
  }
  const seen = new Set();
  for (const record of keySet.keys) {
    if (!validKid(record?.kid) || seen.has(record.kid) ||
        (expectedIds !== undefined && !expectedIds.includes(record.kid)) ||
        !validPublicJwk(record.publicJwk, record.kid)) {
      throw Object.assign(new Error('KMS signer key set invalid'), { code: 'kms_keyset_invalid' });
    }
    seen.add(record.kid);
  }
  if (expectedIds !== undefined &&
      (seen.size !== expectedIds.length || expectedIds.some(kid => !seen.has(kid)))) {
    throw Object.assign(new Error('KMS signer key set invalid'), { code: 'kms_keyset_invalid' });
  }
  return keySet;
}
function diagnosticFor(error) {
  const code = error?.code;
  if (typeof code === 'string' && [
    'kms_configuration_missing', 'kms_configuration_invalid', 'kms_http_401',
    'kms_http_403', 'kms_http_404', 'kms_http_5xx', 'kms_invalid_content_type',
    'kms_response_oversized', 'kms_provider_mismatch', 'kms_keyset_invalid',
    'kms_signature_invalid', 'kms_upstream_error', 'kms_health_transport_error',
    'kms_keys_transport_error', 'kms_sign_transport_error',
    'kms_health_transport_timeout_error', 'kms_health_transport_network_error',
    'kms_health_transport_unknown_error', 'kms_keys_transport_timeout_error',
    'kms_keys_transport_network_error', 'kms_keys_transport_unknown_error',
    'kms_sign_transport_timeout_error', 'kms_sign_transport_network_error',
    'kms_sign_transport_unknown_error',
    'kms_health_transport_dns_error', 'kms_keys_transport_dns_error', 'kms_sign_transport_dns_error',
    'kms_health_transport_tls_error', 'kms_keys_transport_tls_error', 'kms_sign_transport_tls_error',
    'kms_health_transport_connection_error', 'kms_keys_transport_connection_error', 'kms_sign_transport_connection_error',
  ].includes(code)) return code;
  return 'kms_upstream_error';
}
function logSafeKmsDiagnostic(endpoint, error) {
  // Only emit a static endpoint label and an allowlisted diagnostic code.
  // Never log request headers, URLs, response bodies, or exception messages.
  console.warn('dii_kms_upstream_failure', {
    endpoint,
    diagnostic: diagnosticFor(error),
  });
}

async function handle(request, env, path, fetchImpl) {
  const routes = ['/internal/signing/v1/health', '/internal/signing/v1/keys', '/internal/signing/v1/sign'];
  if (!routes.includes(path)) return null;
  const qualificationAttempt = request.headers.has('x-dii-qualification-authorization');
  const authMode = await authorized(request, env, path);
  if (!authMode) return json({ error: 'unauthorized',
    ...(qualificationAttempt ? { diagnostic: 'qualification_auth_rejected' } : {}) }, 401);

  if (path.endsWith('/health')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try {
      const health = validateHealth(await kmsRequest(env, '/internal/signing/v1/health', 'GET', undefined, fetchImpl));
      return json(health);
    } catch (error) {
      logSafeKmsDiagnostic('health', error);
      return json({ error: 'signer_not_ready',
        ...(authMode === 'qualification' ? { diagnostic: diagnosticFor(error) } : {}) }, 503);
    }
  }
  if (path.endsWith('/keys')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try {
      const keySet = validateKeySet(
        await kmsRequest(env, '/internal/signing/v1/keys', 'GET', undefined, fetchImpl),
      );
      return json(keySet);
    } catch (error) {
      logSafeKmsDiagnostic('keys', error);
      return json({ error: 'signer_not_ready',
        ...(authMode === 'qualification' ? { diagnostic: diagnosticFor(error) } : {}) }, 503);
    }
  }
  if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405);
  if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) {
    return json({ error: 'invalid_request' }, 400);
  }
  const declared = request.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > 40000)) return json({ error: 'request_too_large' }, 413);
  let body;
  try {
    const raw = await request.text();
    if (raw.length > 40000) return json({ error: 'request_too_large' }, 413);
    body = JSON.parse(raw);
  } catch { return json({ error: 'invalid_request' }, 400); }
  if (!body || typeof body !== 'object' || Array.isArray(body) ||
      Object.keys(body).some(key => !['kid', 'signingInput'].includes(key)) ||
      !validKid(body.kid) || !validSigningInput(body.signingInput, body.kid)) {
    return json({ error: 'invalid_signing_request' }, 400);
  }
  try {
    const [keySet, signed] = await Promise.all([
      kmsRequest(env, '/internal/signing/v1/keys', 'GET', undefined, fetchImpl),
      kmsRequest(env, '/internal/signing/v1/sign', 'POST', body, fetchImpl),
    ]);
    const keys = validateKeySet(keySet);
    const record = keys.keys.find(item => item.kid === signed?.kid);
    const signature = typeof signed?.signature === 'string' ? decode(signed.signature) : null;
    if (!record || signed.kid !== body.kid || !signature || signature.length !== 64) {
      throw Object.assign(new Error('KMS signer signature metadata invalid'), { code: 'kms_signature_invalid' });
    }
    const publicKey = await crypto.subtle.importKey('jwk', record.publicJwk,
      { name: 'Ed25519' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signature, encoder.encode(body.signingInput))) {
      throw Object.assign(new Error('KMS signer signature verification failed'), { code: 'kms_signature_invalid' });
    }
    return json(signed);
  } catch (error) {
    logSafeKmsDiagnostic('sign', error);
    return json({ error: 'signing_unavailable',
      ...(authMode === 'qualification' ? { diagnostic: diagnosticFor(error) } : {}) }, 503);
  }
}
export function createDiiSigningWorker({ fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  return Object.freeze({
    async fetch(request, env) {
      const url = new URL(request.url);
      if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);
      return await handle(request, env, url.pathname, fetchImpl) ?? json({ error: 'not_found' }, 404);
    },
  });
}
export default createDiiSigningWorker();
