const encoder = new TextEncoder();
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});
const b64url = bytes => {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('=', '').replaceAll('+', '-').replaceAll('/', '_');
};
const validKid = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value);
const validEd25519Coordinate = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  try {
    const decoded = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '=');
    return decoded.length === 32 && b64url(Uint8Array.from(decoded, character => character.charCodeAt(0))) === value;
  } catch { return false; }
};
const validJwk = (value, privateKey = false) => {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      value.kty !== 'OKP' || value.crv !== 'Ed25519' || !validEd25519Coordinate(value.x)) return false;
  const allowed = privateKey
    ? new Set(['kty', 'crv', 'x', 'd', 'use', 'alg', 'kid'])
    : new Set(['kty', 'crv', 'x', 'use', 'alg', 'kid']);
  if (Object.keys(value).some(key => !allowed.has(key))) return false;
  if ((value.use !== undefined && value.use !== 'sig') ||
      (value.alg !== undefined && value.alg !== 'EdDSA') ||
      (privateKey && !validEd25519Coordinate(value.d))) return false;
  return true;
};

function keyConfiguration(env) {
  if (typeof env?.MDI_SIGNING_KEYS_JSON !== 'string' || env.MDI_SIGNING_KEYS_JSON.length > 5000) return null;
  try {
    const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
    if (!config || typeof config !== 'object' || Array.isArray(config) ||
        Object.keys(config).some(key => !['activeKid', 'keys'].includes(key)) ||
        !validKid(config.activeKid) || !Array.isArray(config.keys) || config.keys.length < 1 || config.keys.length > 12) return null;
    const ids = new Set();
    for (const item of config.keys) {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          Object.keys(item).some(key => !['kid', 'publicJwk', 'privateJwk'].includes(key)) ||
          !validKid(item.kid) || ids.has(item.kid) || !validJwk(item.publicJwk) ||
          item.publicJwk.kid !== undefined && item.publicJwk.kid !== item.kid) return null;
      ids.add(item.kid);
      if (item.kid === config.activeKid) {
        if (!validJwk(item.privateJwk, true) || (item.privateJwk.kid !== undefined && item.privateJwk.kid !== item.kid)) return null;
      } else if (item.privateJwk !== undefined) return null;
    }
    const active = config.keys.find(item => item.kid === config.activeKid);
    if (!active || active.privateJwk.x !== active.publicJwk.x) return null;
    return { activeKid: config.activeKid, keys: config.keys };
  } catch {
    return null;
  }
}

async function authorized(request, env) {
  const expectedSecrets = [
    env?.MDI_SIGNER_SHARED_SECRET,
    env?.DII_STATE_AUTHORITY_SHARED_SECRET,
  ].filter(value => typeof value === 'string' && value.length >= 32);
  const supplied = request.headers.get('x-mdi-signer-authorization') ?? '';
  if (expectedSecrets.length === 0 || supplied.length < 32 || supplied.length > 512) return false;
  const suppliedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(supplied)));
  for (const expected of expectedSecrets) {
    const expectedDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(expected)));
    let difference = 0;
    for (let i = 0; i < expectedDigest.length; i++) difference |= expectedDigest[i] ^ suppliedDigest[i];
    if (difference === 0) return true;
  }
  return false;
}

async function importActivePrivateKey(config) {
  const active = config.keys.find(item => item.kid === config.activeKid);
  return crypto.subtle.importKey('jwk', active.privateJwk, { name: 'Ed25519' }, false, ['sign']);
}

async function readBoundedJson(request) {
  const declaredLength = request.headers.get('content-length');
  if (declaredLength !== null && /^\d+$/.test(declaredLength) && Number(declaredLength) > 40000) return null;
  if (!request.body) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 40000) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder().decode(bytes)); } catch { return undefined; }
}

function decodeBase64UrlJson(value) {
  try {
    const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    if (b64url(bytes) !== value) return null;
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch { return null; }
}

function validSigningInput(value, kid) {
  const parts = value.split('.');
  if (parts.length !== 2 || parts.some(part => !part)) return false;
  const header = decodeBase64UrlJson(parts[0]);
  const claims = decodeBase64UrlJson(parts[1]);
  return Boolean(header && typeof header === 'object' && !Array.isArray(header) &&
    header.alg === 'EdDSA' && header.typ === 'JWT' && header.kid === kid &&
    Object.keys(header).every(key => ['alg', 'typ', 'kid'].includes(key)) &&
    claims && typeof claims === 'object' && !Array.isArray(claims));
}

async function handleSigningRequest(request, env, pathname) {
  if (!['/internal/signing/v1/health', '/internal/signing/v1/keys', '/internal/signing/v1/sign'].includes(pathname)) return null;
  if (!await authorized(request, env)) return json({ error: 'unauthorized' }, 401);
  const config = keyConfiguration(env);
  if (!config) return json({ error: 'signer_not_configured' }, 503);

  if (pathname === '/internal/signing/v1/keys') {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    return json({
      keys: config.keys.map(item => ({ kid: item.kid, publicJwk: item.publicJwk })),
    });
  }

  if (pathname === '/internal/signing/v1/health') {
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    try {
      const privateKey = await importActivePrivateKey(config);
      const publicJwk = config.keys.find(item => item.kid === config.activeKid).publicJwk;
      const publicKey = await crypto.subtle.importKey('jwk', publicJwk, { name: 'Ed25519' }, false, ['verify']);
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const signature = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, challenge);
      const valid = await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signature, challenge);
      if (!valid) return json({ error: 'signer_key_mismatch' }, 503);
      return json({ status: 'ready', activeKid: config.activeKid, keyIds: config.keys.map(item => item.kid) });
    } catch {
      return json({ error: 'signer_not_ready' }, 503);
    }
  }

  if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405);
  if (!(request.headers.get('content-type') ?? '').toLowerCase().startsWith('application/json')) {
    return json({ error: 'invalid_request' }, 400);
  }
  const body = await readBoundedJson(request);
  if (body === null) return json({ error: 'request_too_large' }, 413);
  if (body === undefined) return json({ error: 'invalid_request' }, 400);
  if (body?.kid !== config.activeKid || typeof body?.signingInput !== 'string' ||
      body.signingInput.length < 20 || body.signingInput.length > 32768 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(body.signingInput) || !validSigningInput(body.signingInput, config.activeKid)) {
    return json({ error: 'invalid_signing_request' }, 400);
  }
  try {
    const privateKey = await importActivePrivateKey(config);
    const signature = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, encoder.encode(body.signingInput));
    return json({ kid: config.activeKid, signature: b64url(signature) });
  } catch {
    return json({ error: 'signing_unavailable' }, 503);
  }
}

export { handleSigningRequest, keyConfiguration };
