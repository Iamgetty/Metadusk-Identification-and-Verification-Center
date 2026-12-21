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
function validSigningInput(input, kid) {
  if (typeof input !== 'string' || input.length < 20 || input.length > 32768) return false;
  const parts = input.split('.');
  if (parts.length !== 2 || !parts.every(Boolean)) return false;
  try {
    const headerBytes = decode(parts[0]), claimsBytes = decode(parts[1]);
    if (!headerBytes || !claimsBytes) return false;
    const header = JSON.parse(new TextDecoder().decode(headerBytes));
    const claims = JSON.parse(new TextDecoder().decode(claimsBytes));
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
  const qualificationSecret = env.DII_QUALIFICATION_SHARED_SECRET;
  const qualificationSupplied = request.headers.get('x-dii-qualification-authorization') || '';
  if (qualificationPaths.includes(path) &&
      typeof qualificationSecret === 'string' && qualificationSecret.length >= 32 &&
      qualificationSupplied.length >= 32 && qualificationSupplied.length <= 512) {
    const suppliedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(qualificationSupplied)));
    const expectedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(qualificationSecret)));
    let difference = 0;
    for (let i = 0; i < suppliedDigest.length; i++) difference |= suppliedDigest[i] ^ expectedDigest[i];
    if (difference === 0) return 'qualification';
  }
  const expectedSecrets = [env.DII_STATE_AUTHORITY_SHARED_SECRET, env.MDI_SIGNER_SHARED_SECRET]
    .filter(value => typeof value === 'string' && value.length >= 32);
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
async function nativeRequest(env, path, method = 'GET', body) {
  if (!env.DII_NATIVE_SIGNER || typeof env.DII_NATIVE_SIGNER_AUTHORIZATION !== 'string' ||
      env.DII_NATIVE_SIGNER_AUTHORIZATION.length < 32) throw Object.assign(new Error('native signer unavailable'), { code: 'native_binding_missing' });
  const headers = { 'x-mdi-signer-authorization': env.DII_NATIVE_SIGNER_AUTHORIZATION,
    'cache-control': 'no-store' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const response = await env.DII_NATIVE_SIGNER.fetch(new Request(
    'https://metadusk-dii-signer-native.internal' + path,
    { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) },
  ));
  if (!response.ok) throw Object.assign(new Error('native signer request failed'), { code: `native_http_${response.status}` });
  const contentType = response.headers.get('content-type') || '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) throw Object.assign(new Error('invalid native signer response'), { code: 'native_invalid_content_type' });
  const text = await response.text();
  if (text.length > 8192) throw Object.assign(new Error('oversized native signer response'), { code: 'native_response_oversized' });
  return JSON.parse(text);
}
async function handle(request, env, path) {
  if (!['/internal/signing/v1/health', '/internal/signing/v1/keys', '/internal/signing/v1/sign'].includes(path)) return null;
  const qualificationAttempt = ['/internal/signing/v1/health', '/internal/signing/v1/keys',
    '/internal/signing/v1/sign'].includes(path) &&
    request.headers.has('x-dii-qualification-authorization');
  const authMode = await authorized(request, env, path);
  if (!authMode) return json({ error: 'unauthorized',
    ...(qualificationAttempt ? { diagnostic: 'qualification_auth_rejected' } : {}) }, 401);
  if (path.endsWith('/health') || path.endsWith('/keys')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try { return json(await nativeRequest(env, path)); }
    catch (error) {
      const response = { error: 'signer_not_ready' };
      if (authMode === 'qualification') response.diagnostic =
        ['native_binding_missing', 'native_http_401', 'native_http_403', 'native_http_404',
          'native_http_5xx', 'native_invalid_content_type', 'native_response_oversized'].includes(error?.code)
          ? (error.code === 'native_http_5xx' ? error.code : error.code)
          : (typeof error?.code === 'string' && /^native_http_\d{3}$/.test(error.code)
            ? (Number(error.code.slice(-3)) >= 500 ? 'native_http_5xx' : error.code)
            : 'native_upstream_error');
      return json(response, 503);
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
  if (!body || typeof body.kid !== 'string' || !validSigningInput(body.signingInput, body.kid)) {
    return json({ error: 'invalid_signing_request' }, 400);
  }
  try {
    const [keys, signed] = await Promise.all([
      nativeRequest(env, '/internal/signing/v1/keys'),
      nativeRequest(env, '/internal/signing/v1/sign', 'POST', body),
    ]);
    const record = keys.keys?.find(item => item.kid === signed.kid);
    const signature = typeof signed.signature === 'string' ? decode(signed.signature) : null;
    if (!record || signed.kid !== body.kid || !signature || signature.length !== 64) {
      return json({ error: 'invalid_signer_response' }, 503);
    }
    const publicKey = await crypto.subtle.importKey('jwk', record.publicJwk,
      { name: 'Ed25519' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signature, encoder.encode(body.signingInput))) {
      return json({ error: 'signature_verification_failed' }, 503);
    }
    return json(signed);
  } catch (error) {
    const response = { error: 'signing_unavailable' };
    if (authMode === 'qualification') response.diagnostic =
      typeof error?.code === 'string' && /^native_http_\d{3}$/.test(error.code)
        ? (Number(error.code.slice(-3)) >= 500 ? 'native_http_5xx' : error.code)
        : (['native_binding_missing', 'native_invalid_content_type', 'native_response_oversized'].includes(error?.code)
          ? error.code : 'native_upstream_error');
    return json(response, 503);
  }
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);
    return await handle(request, env, url.pathname) ?? json({ error: 'not_found' }, 404);
  },
};
