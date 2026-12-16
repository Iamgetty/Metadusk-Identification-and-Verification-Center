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
function validInput(input, kid) {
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
function baseUrl(env) {
  if (typeof env.DII_KMS_SIGNER_URL !== 'string') throw new Error('KMS signer URL missing');
  const url = new URL(env.DII_KMS_SIGNER_URL);
  if (url.protocol !== 'https:' || !url.hostname.endsWith('.execute-api.eu-north-1.amazonaws.com') ||
      url.username || url.password || url.search || url.hash) throw new Error('KMS signer URL is not the approved AWS endpoint');
  return url.toString().replace(/\/$/, '');
}
async function callApi(env, path, body) {
  const url = baseUrl(env) + '/internal/signing/v1/' + path;
  const headers = { 'x-dii-kms-signer-authorization': env.DII_KMS_SIGNER_AUTHORIZATION };
  const init = { method: body ? 'POST' : 'GET', headers, signal: AbortSignal.timeout(8000) };
  if (body) { headers['content-type'] = 'application/json'; init.body = JSON.stringify(body); }
  const response = await fetch(url, init);
  if (!response.ok) throw new Error('KMS signer API unavailable');
  return response.json();
}
async function authorized(request, env) {
  const expected = env.DII_STATE_AUTHORITY_SHARED_SECRET;
  const supplied = request.headers.get('x-mdi-signer-authorization') || '';
  if (typeof expected !== 'string' || expected.length < 32 || supplied.length !== expected.length) return false;
  const a = await crypto.subtle.digest('SHA-256', encoder.encode(supplied));
  const b = await crypto.subtle.digest('SHA-256', encoder.encode(expected));
  const aa = new Uint8Array(a), bb = new Uint8Array(b);
  let diff = 0; for (let i = 0; i < aa.length; i++) diff |= aa[i] ^ bb[i];
  return diff === 0;
}
async function handle(request, env, path) {
  if (!['/internal/signing/v1/health', '/internal/signing/v1/keys', '/internal/signing/v1/sign'].includes(path)) return null;
  if (!await authorized(request, env)) return json({ error: 'unauthorized' }, 401);
  if (path.endsWith('/health')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try { return json(await callApi(env, 'health')); } catch { return json({ error: 'signer_not_ready' }, 503); }
  }
  if (path.endsWith('/keys')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try { return json(await callApi(env, 'keys')); } catch { return json({ error: 'signer_not_ready' }, 503); }
  }
  if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405);
  let body;
  try { body = await request.json(); } catch { return json({ error: 'invalid_request' }, 400); }
  if (!body || typeof body.kid !== 'string' || !validInput(body.signingInput, body.kid)) {
    return json({ error: 'invalid_signing_request' }, 400);
  }
  try {
    const [keys, result] = await Promise.all([
      callApi(env, 'keys'),
      callApi(env, 'sign', body),
    ]);
    const record = keys.keys?.find(item => item.kid === result.kid);
    const signature = decode(result.signature);
    if (!record || result.kid !== body.kid || !signature || signature.length !== 64) {
      return json({ error: 'invalid_signer_response' }, 503);
    }
    const publicKey = await crypto.subtle.importKey('jwk', record.publicJwk,
      { name: 'Ed25519' }, false, ['verify']);
    const valid = await crypto.subtle.verify({ name: 'Ed25519' }, publicKey,
      signature, encoder.encode(body.signingInput));
    if (!valid) return json({ error: 'signature_verification_failed' }, 503);
    return json(result);
  } catch { return json({ error: 'signing_unavailable' }, 503); }
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);
    return await handle(request, env, url.pathname) ?? json({ error: 'not_found' }, 404);
  },
};
