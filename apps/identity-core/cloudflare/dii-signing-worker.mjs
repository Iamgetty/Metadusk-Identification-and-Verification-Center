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
function validKid(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value);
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
function loadKeySet(env) {
  if (typeof env.MDI_SIGNING_KEYS_JSON !== 'string' || env.MDI_SIGNING_KEYS_JSON.length > 5000) {
    throw new Error('signing configuration unavailable');
  }
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  if (!validKid(config?.activeKid) || !Array.isArray(config.keys) || config.keys.length < 1 || config.keys.length > 12) {
    throw new Error('invalid signing configuration');
  }
  const ids = new Set();
  const keys = config.keys.map(record => {
    const pub = record?.publicJwk, priv = record?.privateJwk;
    if (!validKid(record?.kid) || ids.has(record.kid) || pub?.kty !== 'OKP' ||
        pub?.crv !== 'Ed25519' || pub?.kid !== record.kid ||
        typeof pub?.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(pub.x) ||
        priv?.kty !== 'OKP' || priv?.crv !== 'Ed25519' || priv?.kid !== record.kid ||
        priv?.x !== pub.x || typeof priv?.d !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(priv.d) ||
        Object.keys(pub).some(k => !['kty','crv','x','use','alg','kid'].includes(k)) ||
        Object.keys(priv).some(k => !['kty','crv','x','d','use','alg','kid'].includes(k))) {
      throw new Error('invalid signing key record');
    }
    ids.add(record.kid);
    return { kid: record.kid,
      publicJwk: { kty:'OKP', crv:'Ed25519', x:pub.x, use:'sig', alg:'EdDSA', kid:record.kid },
      privateJwk: { kty:'OKP', crv:'Ed25519', x:priv.x, d:priv.d, use:'sig', alg:'EdDSA', kid:record.kid } };
  });
  if (!ids.has(config.activeKid)) throw new Error('active signing key missing');
  return { activeKid: config.activeKid, keys };
}
async function loadSigningKey(env) {
  const config = loadKeySet(env);
  const active = config.keys.find(key => key.kid === config.activeKid);
  const key = await crypto.subtle.importKey('jwk', active.privateJwk,
    { name: 'Ed25519' }, false, ['sign']);
  return { config, key };
}
async function authorized(request, env) {
  const expected = env.MDI_SIGNER_SHARED_SECRET;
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
    try {
      const { config } = await loadSigningKey(env);
      return json({ status: 'ready', activeKid: config.activeKid,
        keyIds: config.keys.map(key => key.kid).sort() });
    } catch { return json({ error: 'signer_not_ready' }, 503); }
  }
  if (path.endsWith('/keys')) {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try {
      const config = loadKeySet(env);
      return json({ activeKid: config.activeKid,
        keys: config.keys.map(({ kid, publicJwk }) => ({ kid, publicJwk })) });
    } catch { return json({ error: 'signer_not_ready' }, 503); }
  }
  if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405);
  let body;
  try { body = await request.json(); } catch { return json({ error: 'invalid_request' }, 400); }
  if (!body || typeof body.kid !== 'string' || !validInput(body.signingInput, body.kid)) {
    return json({ error: 'invalid_signing_request' }, 400);
  }
  try {
    const { config, key } = await loadSigningKey(env);
    if (body.kid !== config.activeKid) return json({ error: 'unknown_signing_key' }, 400);
    const signature = await crypto.subtle.sign({ name: 'Ed25519' }, key, encoder.encode(body.signingInput));
    if (signature.byteLength !== 64) return json({ error: 'invalid_signature' }, 503);
    return json({ kid: config.activeKid, signature: b64url(signature) });
  } catch { return json({ error: 'signing_unavailable' }, 503); }
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);
    return await handle(request, env, url.pathname) ?? json({ error: 'not_found' }, 404);
  },
};
