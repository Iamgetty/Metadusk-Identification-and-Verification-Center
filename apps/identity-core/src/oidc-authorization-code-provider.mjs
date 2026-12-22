import { createCipheriv, createDecipheriv, createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';

const b64 = value => Buffer.from(value).toString('base64url');
const sha = value => createHash('sha256').update(value).digest('hex');
const fail = (message, code, status = 400) => Object.assign(new Error(message), { code, status });
const SESSION = /^[A-Za-z0-9_-]{43}$/;
const STATE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9_-]{43,128}$/;
const MAX_OIDC_PROVIDER_RESPONSE_BYTES = 256 * 1024;

async function readJsonResponse(response) {
  const declaredLength = response.headers?.get('content-length');
  if (declaredLength !== null && declaredLength !== undefined &&
      (!/^\d+$/.test(declaredLength) || Number(declaredLength) > MAX_OIDC_PROVIDER_RESPONSE_BYTES)) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error('OIDC provider response exceeds the permitted size.');
  }
  const contentType = response.headers?.get('content-type') ?? '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error('OIDC provider response must use application/json.');
  }
  if (!response.body || typeof response.body.getReader !== 'function') {
    throw new Error('OIDC provider response body is unavailable.');
  }
  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_OIDC_PROVIDER_RESPONSE_BYTES) {
        value.fill(0);
        await reader.cancel();
        throw new Error('OIDC provider response exceeds the permitted size.');
      }
      chunks.push(Buffer.from(value));
      value.fill(0);
    }
    const payload = Buffer.concat(chunks, totalBytes);
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
    } finally {
      payload.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch { /* best-effort stream cleanup */ }
  }
}
const secureUrl = (value, name) => {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new TypeError(name + ' must be an HTTPS URL without credentials or fragment.');
  return value;
};
const secureRedirectUrl = (value, env) => {
  const url = new URL(value);
  if (url.username || url.password || url.hash) throw new TypeError('IDENTITY_OIDC_REDIRECT_URI must not contain credentials or a fragment.');
  if (url.protocol === 'https:') return value;
  const loopback = ['127.0.0.1','[::1]','localhost'].includes(url.hostname);
  if (url.protocol === 'http:' && loopback && ['staging','test'].includes(env.NODE_ENV) &&
      env.IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT === 'true') return value;
  throw new TypeError('IDENTITY_OIDC_REDIRECT_URI must use HTTPS; HTTP is allowed only for explicit staging/test loopback callbacks.');
};
const decodeKey = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) throw new TypeError('IDENTITY_OIDC_SESSION_ENCRYPTION_KEY must be 32-byte base64url.');
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32 || b64(key) !== value) throw new TypeError('OIDC session encryption key is invalid.');
  return key;
};
const encrypt = (key, value) => {
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return { iv: b64(iv), ciphertext: b64(ciphertext), tag: b64(cipher.getAuthTag()) };
};
const decrypt = (key, value) => {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(value.iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(value.tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(value.ciphertext, 'base64url')), decipher.final()]).toString('utf8');
};
const constantEqual = (a, b) => {
  const left = Buffer.from(String(a)), right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
};
const isSupportedRsaSigningJwk = key => {
  if (!key || key.kty !== 'RSA' || key.use !== 'sig' || key.alg !== 'RS256' ||
      (key.key_ops !== undefined && (!Array.isArray(key.key_ops) || !key.key_ops.includes('verify'))) ||
      ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some(member => Object.hasOwn(key, member)) ||
      typeof key.kid !== 'string' || key.kid.length < 1 || key.kid.length > 256 ||
      typeof key.n !== 'string' || !/^[A-Za-z0-9_-]+$/.test(key.n) ||
      typeof key.e !== 'string' || key.e !== 'AQAB') return false;
  const modulus = Buffer.from(key.n, 'base64url');
  return b64(modulus) === key.n && modulus.length >= 256 && modulus.length <= 512 &&
    (modulus[0] & 0x80) === 0x80;
};

export async function createOidcAuthorizationCodeProvider({ env = process.env, stateStore, fetchImpl = fetch } = {}) {
  const issuer = secureUrl(env.IDENTITY_OIDC_ISSUER, 'IDENTITY_OIDC_ISSUER');
  const clientId = env.IDENTITY_OIDC_CLIENT_ID;
  const clientSecret = env.IDENTITY_OIDC_CLIENT_SECRET;
  const redirectUri = secureRedirectUrl(env.IDENTITY_OIDC_REDIRECT_URI, env);
  const tenantId = env.IDENTITY_CUSTOMER_TENANT_ID;
  if (typeof clientId !== 'string' || !clientId || clientId.length > 256 ||
      typeof clientSecret !== 'string' || !clientSecret || clientSecret.length > 4096 ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('OIDC client credentials and a valid customer tenant are required.');
  }
  for (const method of ['saveOidcLoginState','consumeOidcLoginState','saveOidcSession','getOidcSession','deleteOidcSession','saveOidcIdentity','getOidcIdentity']) {
    if (typeof stateStore?.[method] !== 'function') throw new TypeError('Durable customer OIDC state store is missing ' + method + '().');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  const requestJson = async (url, options) => {
    const result = await fetchImpl(url, { ...options, signal: AbortSignal.timeout(8000), redirect: 'error' });
    if (!result.ok) {
      await result.body?.cancel().catch(() => undefined);
      throw fail('OIDC provider request failed.', 'OIDC_PROVIDER_UNAVAILABLE', 503);
    }
    return readJsonResponse(result);
  };
  const encryptionKey = decodeKey(env.IDENTITY_OIDC_SESSION_ENCRYPTION_KEY);
  const allowedScopes = new Set((env.IDENTITY_OIDC_SCOPES ?? 'openid profile email').split(/\s+/).filter(Boolean));
  if (!allowedScopes.has('openid') || allowedScopes.size > 16 || [...allowedScopes].some(scope => !/^[A-Za-z0-9:_-]{1,64}$/.test(scope))) {
    throw new TypeError('IDENTITY_OIDC_SCOPES must contain openid and valid bounded scope names.');
  }
  const discoveryBase = issuer.endsWith('/') ? issuer : issuer + '/';
  const discoveryUrl = new URL('.well-known/openid-configuration', discoveryBase).href;
  const metadata = await requestJson(discoveryUrl, { headers: { accept: 'application/json' } });
  if (metadata.issuer !== issuer || !metadata.authorization_endpoint || !metadata.token_endpoint ||
      !metadata.jwks_uri || !metadata.userinfo_endpoint || !Array.isArray(metadata.response_types_supported) ||
      !metadata.response_types_supported.includes('code') || !Array.isArray(metadata.code_challenge_methods_supported) ||
      !metadata.code_challenge_methods_supported.includes('S256')) {
    throw new Error('OIDC discovery metadata does not satisfy the authorization-code PKCE contract.');
  }
  const authorizationEndpoint = secureUrl(metadata.authorization_endpoint, 'OIDC authorization endpoint');
  const tokenEndpoint = secureUrl(metadata.token_endpoint, 'OIDC token endpoint');
  const jwksUri = secureUrl(metadata.jwks_uri, 'OIDC JWKS URI');
  const userinfoEndpoint = secureUrl(metadata.userinfo_endpoint, 'OIDC userinfo endpoint');
  const revocationEndpoint = metadata.revocation_endpoint ? secureUrl(metadata.revocation_endpoint, 'OIDC revocation endpoint') : null;
  const introspectionEndpoint = metadata.introspection_endpoint ? secureUrl(metadata.introspection_endpoint, 'OIDC introspection endpoint') : null;
  let jwksCache = null, jwksLoadedAt = 0;
  const getJwks = async (force = false) => {
    if (!force && jwksCache && Date.now() - jwksLoadedAt < 300000) return jwksCache;
    const value = await requestJson(jwksUri, { headers: { accept: 'application/json' } });
    if (!Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 50) throw new Error('OIDC JWKS response is invalid.');
    const supportedKeys = value.keys.filter(isSupportedRsaSigningJwk);
    const keyIds = new Set();
    for (const key of supportedKeys) {
      if (keyIds.has(key.kid)) throw fail('OIDC JWKS contains an ambiguous signing key identifier.', 'INVALID_OIDC_JWKS');
      keyIds.add(key.kid);
    }
    jwksCache = supportedKeys;
    if (!jwksCache.length) throw new Error('OIDC provider has no supported RS256 signing key.');
    jwksLoadedAt = Date.now();
    return jwksCache;
  };
  const verifyIdToken = async (token, nonce) => {
    if (typeof token !== 'string' || token.length > 16384) throw fail('OIDC ID token is invalid.', 'INVALID_OIDC_TOKEN');
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some(part => !part || !/^[A-Za-z0-9_-]+$/.test(part))) throw fail('OIDC ID token is malformed.', 'INVALID_OIDC_TOKEN');
    let header, claims, signature;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      signature = Buffer.from(parts[2], 'base64url');
    } catch { throw fail('OIDC ID token is malformed.', 'INVALID_OIDC_TOKEN'); }
    if (parts.some(part => b64(Buffer.from(part, 'base64url')) !== part) ||
        header.alg !== 'RS256' || typeof header.kid !== 'string' || Object.keys(header).some(key => !['alg','kid','typ'].includes(key))) {
      throw fail('OIDC ID token algorithm is not permitted.', 'INVALID_OIDC_TOKEN');
    }
    let keys = await getJwks(), jwk = keys.find(key => key.kid === header.kid);
    if (!jwk) { keys = await getJwks(true); jwk = keys.find(key => key.kid === header.kid); }
    if (!jwk) throw fail('OIDC signing key is unknown.', 'INVALID_OIDC_TOKEN');
    const modulusBytes = Buffer.from(jwk.n, 'base64url');
    if (modulusBytes.length < 256 || modulusBytes.length > 512 || !/^(?:AQAB|AwEAAQ)$/.test(jwk.e)) {
      throw fail('OIDC RSA signing key is below the permitted strength.', 'INVALID_OIDC_TOKEN');
    }
    const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
    if (signature.length < 128 || !verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), publicKey, signature)) {
      throw fail('OIDC ID token signature is invalid.', 'INVALID_OIDC_TOKEN');
    }
    const now = Math.floor(Date.now() / 1000), audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const validAudience = audience.length > 0 && audience.every(value => typeof value === 'string' && value.length > 0) &&
      new Set(audience).size === audience.length;
    if (!validAudience || claims.iss !== issuer || !audience.includes(clientId) ||
        (claims.azp !== undefined && claims.azp !== clientId) ||
        (audience.length > 1 && claims.azp !== clientId) ||
        !Number.isInteger(claims.exp) || claims.exp <= now ||
        !Number.isInteger(claims.iat) || claims.iat > now + 60 ||
        claims.nbf !== undefined && (!Number.isInteger(claims.nbf) || claims.nbf > now) ||
        typeof claims.sub !== 'string' || claims.sub.length < 1 || claims.sub.length > 256 || /[\u0000-\u001f\u007f]/.test(claims.sub) ||
        claims.auth_time !== undefined && (!Number.isInteger(claims.auth_time) || claims.auth_time > now + 60) ||
        !constantEqual(claims.nonce, nonce)) {
      throw fail('OIDC ID token claims are invalid.', 'INVALID_OIDC_TOKEN');
    }
    return claims;
  };
  const userInfo = async accessToken => requestJson(userinfoEndpoint, { headers: { authorization: 'Bearer ' + accessToken, accept: 'application/json' } });
  const formEncode = value => new URLSearchParams({ value }).toString().slice('value='.length);
  const basic = 'Basic ' + Buffer.from(formEncode(clientId) + ':' + formEncode(clientSecret)).toString('base64');
  const callIntrospection = async accessToken => {
    if (!introspectionEndpoint) return null;
    return requestJson(introspectionEndpoint, {
      method: 'POST', headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({ token: accessToken, token_type_hint: 'access_token' }),
    });
  };
  const provider = {
    contractVersion: '2.0.0',
    async beginLogin({ scope = 'openid profile email' } = {}) {
      if (typeof scope !== 'string' || scope.length > 256) throw fail('OIDC scope request is invalid.', 'INVALID_OIDC_SCOPE');
      const requestedScopes = scope.trim().split(/\s+/).filter(Boolean);
      if (!requestedScopes.includes('openid') || new Set(requestedScopes).size !== requestedScopes.length ||
          requestedScopes.some(value => !allowedScopes.has(value))) throw fail('OIDC scope request is not permitted.', 'INVALID_OIDC_SCOPE');
      scope = requestedScopes.join(' ');
      const state = b64(randomBytes(32)), nonce = b64(randomBytes(32)), verifier = b64(randomBytes(32));
      const challenge = b64(createHash('sha256').update(verifier).digest());
      const expiresAt = Math.floor(Date.now() / 1000) + 300;
      await stateStore.saveOidcLoginState(sha(state), { tenantId, nonce, encryptedVerifier: encrypt(encryptionKey, verifier), createdAt: Math.floor(Date.now() / 1000) }, expiresAt);
      const url = new URL(authorizationEndpoint);
      for (const [key, value] of Object.entries({ response_type: 'code', response_mode: 'query', client_id: clientId,
        redirect_uri: redirectUri, scope, state, nonce, code_challenge: challenge, code_challenge_method: 'S256' })) url.searchParams.set(key, value);
      return { authorizationUrl: url.href, expiresIn: 300 };
    },
    async completeLogin({ code, state }) {
      if (typeof code !== 'string' || code.length < 1 || code.length > 4096 || !STATE.test(state ?? '')) throw fail('OIDC callback is invalid.', 'INVALID_OIDC_CALLBACK');
      const transaction = await stateStore.consumeOidcLoginState(sha(state));
      const nowSeconds = Math.floor(Date.now() / 1000);
      if (!transaction || transaction.tenantId !== tenantId ||
          !Number.isInteger(transaction.createdAt) || transaction.createdAt > nowSeconds + 60 ||
          nowSeconds - transaction.createdAt > 300 || !transaction.encryptedVerifier ||
          typeof transaction.encryptedVerifier.iv !== 'string' ||
          typeof transaction.encryptedVerifier.ciphertext !== 'string' ||
          typeof transaction.encryptedVerifier.tag !== 'string') {
        throw fail('OIDC login state is invalid, expired or already used.', 'INVALID_OIDC_STATE');
      }
      let codeVerifier;
      try { codeVerifier = decrypt(encryptionKey, transaction.encryptedVerifier); }
      catch { throw fail('OIDC login state is invalid, expired or already used.', 'INVALID_OIDC_STATE'); }
      if (!VERIFIER.test(codeVerifier)) throw fail('OIDC login state is invalid, expired or already used.', 'INVALID_OIDC_STATE');
      const tokenResponse = await requestJson(tokenEndpoint, {
        method: 'POST', headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: codeVerifier }),
      });
      if (tokenResponse.token_type?.toLowerCase() !== 'bearer' || typeof tokenResponse.access_token !== 'string' ||
          !tokenResponse.access_token || tokenResponse.access_token.length > 8192 || !Number.isInteger(tokenResponse.expires_in) || tokenResponse.expires_in < 30 || tokenResponse.expires_in > 86400 ||
          typeof tokenResponse.id_token !== 'string') throw fail('OIDC token response is invalid.', 'INVALID_OIDC_TOKEN');
      const idClaims = await verifyIdToken(tokenResponse.id_token, transaction.nonce);
      const info = await userInfo(tokenResponse.access_token);
      if (info.sub !== idClaims.sub || typeof info.sub !== 'string') throw fail('OIDC user information does not match the ID token subject.', 'INVALID_OIDC_SUBJECT');
      const expiresAt = Math.floor(Date.now() / 1000) + tokenResponse.expires_in;
      const sessionToken = b64(randomBytes(32));
      const identity = { id: 'mdi_ext_' + b64(Buffer.from(tenantId)) + '.' + b64(Buffer.from(info.sub)), subject: info.sub, email: typeof info.email === 'string' ? info.email : null,
        displayName: typeof info.name === 'string' ? info.name.slice(0,100) : null, status: 'active' };
      await stateStore.saveOidcIdentity(info.sub, { subject: identity.subject, email: identity.email, displayName: identity.displayName, status: 'active' });
      const authTime = new Date((Number.isInteger(idClaims.auth_time) ? idClaims.auth_time : idClaims.iat) * 1000).toISOString();
      const encrypted = encrypt(encryptionKey, tokenResponse.access_token);
      await stateStore.saveOidcSession(sha(sessionToken), { tenantId, identity, authTime, expiresAt: expiresAt * 1000, encryptedAccessToken: encrypted }, expiresAt);
      return { sessionToken, identity, authTime, expiresAt: new Date(expiresAt * 1000).toISOString() };
    },
    async authenticate() { throw fail('OIDC login requires authorization-code redirect flow.', 'OIDC_AUTHORIZATION_REQUIRED', 409); },
    async verifySession(sessionToken) {
      if (!SESSION.test(sessionToken ?? '')) return null;
      try {
        const session = await stateStore.getOidcSession(sha(sessionToken));
        if (!session || session.tenantId !== tenantId || !session.encryptedAccessToken ||
            !session.identity || typeof session.identity.subject !== 'string' ||
            !Number.isSafeInteger(session.expiresAt) || session.expiresAt <= Date.now()) return null;
        const accessToken = decrypt(encryptionKey, session.encryptedAccessToken);
        const introspection = await callIntrospection(accessToken);
        if (introspection && (introspection.active !== true || introspection.sub !== session.identity.subject ||
            !Number.isInteger(introspection.exp) || introspection.exp <= Math.floor(Date.now()/1000))) return null;
        const info = await userInfo(accessToken);
        if (info.sub !== session.identity.subject) return null;
        const expiresAt = new Date(session.expiresAt ?? (Math.floor(Date.now()/1000) + 300) * 1000).toISOString();
        if (Date.parse(expiresAt) <= Date.now()) return null;
        const identity = { subject: info.sub, email: typeof info.email === 'string' ? info.email : null,
          displayName: typeof info.name === 'string' ? info.name.slice(0,100) : null, status: 'active' };
        await stateStore.saveOidcIdentity(info.sub, identity);
        return { subject: info.sub, expiresAt, authTime: session.authTime, identity };
      } catch { return null; }
    },
    async revokeSession(sessionToken) {
      if (!SESSION.test(sessionToken ?? '')) return false;
      const session = await stateStore.getOidcSession(sha(sessionToken));
      if (!session || session.tenantId !== tenantId) return false;
      try {
        const accessToken = decrypt(encryptionKey, session.encryptedAccessToken);
        if (revocationEndpoint) {
          const response = await fetchImpl(revocationEndpoint, {
            method: 'POST', headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
            body: new URLSearchParams({ token: accessToken, token_type_hint: 'access_token' }),
            signal: AbortSignal.timeout(8000), redirect: 'error',
          });
          if (!response.ok) {
            await response.body?.cancel().catch(() => undefined);
            throw fail('OIDC session revocation failed.', 'OIDC_PROVIDER_UNAVAILABLE', 503);
          }
          await response.body?.cancel().catch(() => undefined);
        }
      } finally {
        // Local revocation must complete even when the encrypted provider token is corrupt
        // or the upstream revocation endpoint is unavailable.
        await stateStore.deleteOidcSession(sha(sessionToken));
      }
      return true;
    },
    async getIdentity(subject) { return stateStore.getOidcIdentity(subject); },
    async updateProfile() { throw fail('Profile updates are owned by the configured OIDC identity provider.', 'IDENTITY_PROFILE_DELEGATED', 409); },
    async healthCheck() { try { return (await getJwks()).length > 0; } catch { return false; } },
    async close() { encryptionKey.fill(0); },
  };
  return Object.freeze(provider);
}
