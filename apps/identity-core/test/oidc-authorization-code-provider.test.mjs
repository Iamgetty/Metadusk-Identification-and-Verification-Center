import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';

const issuer = 'https://issuer.example.test';
const clientId = 'dii-test-client';
const tenantId = 'dii-test-tenant';
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const jsonResponse = value => new Response(JSON.stringify(value), {
  status: 200, headers: { 'content-type': 'application/json' },
});

function fixture(audience, azp, claimOverrides = {}, signingKid = 'test-key', headerKid = signingKid, fixtureOptions = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: signingKid, use: 'sig', alg: 'RS256' };
  const state = new Map();
  const calls = [];
  const requests = [];
  const sessions = new Map();
  let savedNonce = null;
  const stateStore = {
    async saveOidcLoginState(key, record) { savedNonce = record.nonce; state.set(key, record); },
    async consumeOidcLoginState(key) { const value = state.get(key); state.delete(key); return value ?? null; },
    async saveOidcIdentity(subject, record) { calls.push(['identity', subject, record]); },
    async saveOidcSession(key, record, expiresAt) { calls.push(['session', key, record, expiresAt]); sessions.set(key, { ...record }); },
    async getOidcSession(key) { return sessions.get(key) ?? null; },
    async deleteOidcSession(key) { return sessions.delete(key); },
    async getOidcIdentity() { return null; },
  };
  const claims = {
    iss: issuer, aud: audience, sub: 'synthetic-subject',
    exp: Math.floor(Date.now() / 1000) + 600,
    iat: Math.floor(Date.now() / 1000),
    nonce: null,
    ...(azp === undefined ? {} : { azp }),
    ...claimOverrides,
  };
  const fetchImpl = async (url, requestOptions = {}) => {
    requests.push({ url: String(url), options: requestOptions });
    if (String(url).includes('.well-known/openid-configuration')) {
      return jsonResponse({
        issuer, authorization_endpoint: issuer + '/authorize',
        token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks',
        userinfo_endpoint: issuer + '/userinfo',
        ...(fixtureOptions.revocationEndpoint ? { revocation_endpoint: issuer + '/revoke' } : {}),
        response_types_supported: ['code'], code_challenge_methods_supported: ['S256'],
      });
    }
    if (String(url) === issuer + '/jwks') return jsonResponse({ keys: fixtureOptions.jwksKeys ?? [jwk] });
    if (String(url) === issuer + '/token') {
      claims.nonce = savedNonce;
      const header = b64({ alg: 'RS256', kid: headerKid, typ: 'JWT' });
      const payload = b64(claims);
      const input = header + '.' + payload;
      const signature = sign('RSA-SHA256', Buffer.from(input), fixtureOptions.signingPrivateKey ?? privateKey).toString('base64url');
      const deliveredSignature = fixtureOptions.tamperSignature
        ? signature.slice(0, Math.floor(signature.length / 2)) + (signature[Math.floor(signature.length / 2)] === 'A' ? 'B' : 'A') + signature.slice(Math.floor(signature.length / 2) + 1)
        : signature;
      return jsonResponse({
        token_type: 'Bearer', access_token: 'synthetic-access-token',
        expires_in: 600, id_token: input + '.' + deliveredSignature,
      });
    }
    if (String(url) === issuer + '/userinfo') {
      return jsonResponse({ sub: fixtureOptions.userInfoSubject ?? 'synthetic-subject' });
    }
    if (String(url) === issuer + '/revoke') return fixtureOptions.revocationResponse?.() ?? new Response(null, { status: 503 });
    throw new Error('Unexpected synthetic OIDC request.');
  };
  const env = {
    IDENTITY_OIDC_ISSUER: issuer,
    IDENTITY_OIDC_CLIENT_ID: clientId,
    IDENTITY_OIDC_CLIENT_SECRET: 'synthetic-client-secret',
    IDENTITY_OIDC_REDIRECT_URI: 'https://dii.example.test/callback',
    IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
    IDENTITY_CUSTOMER_TENANT_ID: tenantId,
  };
  return { env, stateStore, fetchImpl, calls, requests, sessions, jwk };
}

async function runCallback(f) {
  const provider = await createOidcAuthorizationCodeProvider(f);
  const login = await provider.beginLogin();
  const state = new URL(login.authorizationUrl).searchParams.get('state');
  try {
    return await provider.completeLogin({ code: 'synthetic-code', state });
  } finally {
    await provider.close();
  }
}

test('OIDC session remains verifiable after provider recreation with the same durable state store', async () => {
  const f = fixture(clientId);
  const firstProvider = await createOidcAuthorizationCodeProvider(f);
  let sessionToken;
  try {
    const login = await firstProvider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const session = await firstProvider.completeLogin({ code: 'synthetic-code', state });
    sessionToken = session.sessionToken;
  } finally {
    await firstProvider.close();
  }

  const restartedProvider = await createOidcAuthorizationCodeProvider(f);
  try {
    const verified = await restartedProvider.verifySession(sessionToken);
    assert.equal(verified.subject, 'synthetic-subject');
    assert.equal(verified.identity.subject, 'synthetic-subject');
    assert.equal(await restartedProvider.revokeSession(sessionToken), true);
    assert.equal(await restartedProvider.verifySession(sessionToken), null);
  } finally {
    await restartedProvider.close();
  }
});

test('OIDC ID token accepts a single string audience matching the client', async () => {
  const f = fixture(clientId);
  const result = await runCallback(f);
  assert.equal(result.identity.subject, 'synthetic-subject');
  const savedSession = f.calls.find(call => call[0] === 'session');
  assert.ok(savedSession, 'OIDC session must be persisted');
  assert.ok(Number.isFinite(savedSession[2].expiresAt));
  assert.ok(savedSession[2].expiresAt > Date.now());
  assert.equal(savedSession[2].expiresAt, savedSession[3] * 1000);
});

test('OIDC ID token rejects a multi-audience claim with a non-string member', async () => {
  const f = fixture([clientId, { unexpected: 'object' }], clientId);
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects an incorrect azp even when aud contains only this client', async () => {
  const f = fixture(clientId, 'another-client');
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token requires azp to identify this client for multiple audiences', async () => {
  const f = fixture([clientId, 'another-audience']);
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});


test('OIDC provider rejects non-JSON discovery responses', async () => {
  const f = fixture(clientId);
  f.fetchImpl = async () => new Response('{"issuer":"not-trusted"}', {
    status: 200,
    headers: { 'content-type': 'text/html' },
  });
  await assert.rejects(
    createOidcAuthorizationCodeProvider(f),
    /OIDC provider response must use application\/json/,
  );
});

test('OIDC provider discovery response is rejected when its declared body exceeds the limit', async () => {
  const f = fixture(clientId);
  const bytes = 256 * 1024 + 1;
  f.fetchImpl = async () => new Response('x'.repeat(bytes), {
    status: 200,
    headers: { 'content-length': String(bytes) },
  });
  await assert.rejects(
    createOidcAuthorizationCodeProvider(f),
    /OIDC provider response exceeds the permitted size/,
  );
});

test('OIDC provider response stream is bounded even when content length is absent', async () => {
  const f = fixture(clientId);
  const bytes = 256 * 1024 + 1;
  f.fetchImpl = async () => new Response('x'.repeat(bytes), { status: 200, headers: { 'content-type': 'application/json' } });
  await assert.rejects(
    createOidcAuthorizationCodeProvider(f),
    /OIDC provider response exceeds the permitted size/,
  );
});

test('OIDC callback rejects login transactions without a valid creation timestamp', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    f.stateStore.consumeOidcLoginState = async () => ({
      tenantId,
      nonce: 'synthetic-nonce',
      encryptedVerifier: { iv: 'a', ciphertext: 'b', tag: 'c' },
    });
    await assert.rejects(
      provider.completeLogin({ code: 'synthetic-code', state }),
      { code: 'INVALID_OIDC_STATE' },
    );
  } finally {
    await provider.close();
  }
});

test('OIDC session verification enforces the persisted provider token expiry', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const completed = await provider.completeLogin({ code: 'synthetic-code', state });
    assert.ok(await provider.verifySession(completed.sessionToken));

    const sessionKey = [...f.sessions.keys()][0];
    const session = f.sessions.get(sessionKey);
    f.sessions.set(sessionKey, { ...session, expiresAt: Date.now() - 1000 });
    const upstreamCallsBefore = f.requests.length;
    assert.equal(await provider.verifySession(completed.sessionToken), null);
    assert.equal(f.requests.length, upstreamCallsBefore, 'expired local session must be rejected before introspection or userinfo requests');
  } finally {
    await provider.close();
  }
});

test('OIDC session verification fails closed when the stored encrypted token is corrupt', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const completed = await provider.completeLogin({ code: 'synthetic-code', state });
    const sessionKey = [...f.sessions.keys()][0];
    const session = f.sessions.get(sessionKey);
    f.sessions.set(sessionKey, {
      ...session,
      encryptedAccessToken: { ...session.encryptedAccessToken, ciphertext: 'corrupt' },
    });

    assert.equal(await provider.verifySession(completed.sessionToken), null);
  } finally {
    await provider.close();
  }
});

test('OIDC revocation deletes the local session even when its encrypted token is corrupt', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const completed = await provider.completeLogin({ code: 'synthetic-code', state });
    const sessionKey = [...f.sessions.keys()][0];
    const session = f.sessions.get(sessionKey);
    f.sessions.set(sessionKey, {
      ...session,
      encryptedAccessToken: { ...session.encryptedAccessToken, ciphertext: 'corrupt' },
    });

    await assert.rejects(() => provider.revokeSession(completed.sessionToken));
    assert.equal(f.sessions.has(sessionKey), false, 'corrupt local session must still be removed');
  } finally {
    await provider.close();
  }
});


test('OIDC ID token rejects an expired exp claim', async () => {
  const f = fixture(clientId, undefined, { exp: Math.floor(Date.now() / 1000) - 1 });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects an issued-at claim beyond clock tolerance', async () => {
  const f = fixture(clientId, undefined, { iat: Math.floor(Date.now() / 1000) + 300 });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects a not-before claim in the future', async () => {
  const f = fixture(clientId, undefined, { nbf: Math.floor(Date.now() / 1000) + 60 });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects an issuer mismatch despite a valid signature', async () => {
  const f = fixture(clientId, undefined, { iss: 'https://attacker.example.test' });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects a duplicate audience list', async () => {
  const f = fixture([clientId, clientId], clientId);
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
});

test('OIDC ID token rejects an unknown signing key identifier', async () => {
  const f = fixture(clientId, undefined, {}, 'test-key', 'untrusted-key-id');
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    await assert.rejects(provider.completeLogin({ code: 'synthetic-code', state }), { code: 'INVALID_OIDC_TOKEN' });
  } finally {
    await provider.close();
  }
});


test('OIDC authorization-code flow binds the S256 challenge to the submitted verifier', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const authorization = new URL(login.authorizationUrl);
    assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
    const challenge = authorization.searchParams.get('code_challenge');
    assert.match(challenge, /^[A-Za-z0-9_-]{43}$/);

    const state = authorization.searchParams.get('state');
    await provider.completeLogin({ code: 'synthetic-code', state });
    const tokenRequest = f.requests.find(request => request.url === issuer + '/token');
    assert.ok(tokenRequest, 'authorization code must be exchanged at the token endpoint');
    const form = new URLSearchParams(tokenRequest.options.body);
    const verifier = form.get('code_verifier');
    assert.match(verifier, /^[A-Za-z0-9_-]{43,128}$/);
    assert.equal(createHash('sha256').update(verifier).digest('base64url'), challenge);
    assert.equal(form.get('redirect_uri'), f.env.IDENTITY_OIDC_REDIRECT_URI);
  } finally {
    await provider.close();
  }
});

test('OIDC authorization state is consumed once and cannot be replayed', async () => {
  const f = fixture(clientId);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    await provider.completeLogin({ code: 'synthetic-code', state });
    await assert.rejects(
      provider.completeLogin({ code: 'synthetic-code', state }),
      { code: 'INVALID_OIDC_STATE' },
    );
    assert.equal(f.requests.filter(request => request.url === issuer + '/token').length, 1);
  } finally {
    await provider.close();
  }
});


test('OIDC ID token rejects a tampered RS256 signature before persisting a session', async () => {
  const f = fixture(clientId, undefined, {}, 'test-key', 'test-key', { tamperSignature: true });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_TOKEN' });
  assert.equal(f.calls.some(call => call[0] === 'session'), false);
});

test('OIDC authorization flow rejects userinfo subject substitution', async () => {
  const f = fixture(clientId, undefined, {}, 'test-key', 'test-key', {
    userInfoSubject: 'different-synthetic-subject',
  });
  await assert.rejects(runCallback(f), { code: 'INVALID_OIDC_SUBJECT' });
  assert.equal(f.calls.some(call => call[0] === 'session'), false);
});


test('OIDC provider rejects duplicate supported JWKS key identifiers before session persistence', async () => {
  const jwksKeys = [];
  const g = fixture(clientId, undefined, {}, 'duplicate-key', 'duplicate-key', { jwksKeys });
  jwksKeys.push(g.jwk, g.jwk);
  await assert.rejects(runCallback(g), { code: 'INVALID_OIDC_JWKS' });
  assert.equal(g.calls.some(call => call[0] === 'session'), false);
});

test('OIDC provider health check rejects ambiguous signing key identifiers', async () => {
  const jwksKeys = [];
  const f = fixture(clientId, undefined, {}, 'duplicate-health-key', 'duplicate-health-key', { jwksKeys });
  jwksKeys.push(f.jwk, f.jwk);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await provider.close();
  }
});

test('OIDC provider health check requires a supported RS256 signing key', async () => {
  const jwksKeys = [];
  const f = fixture(clientId, undefined, {}, 'unsupported-health-key', 'unsupported-health-key', { jwksKeys });
  jwksKeys.push({ ...f.jwk, alg: 'HS256' });
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await provider.close();
  }
});


test('OIDC JWKS health check rejects malformed or weak RSA signing key material', async () => {
  const malformedKeys = [
    { n: 'not*base64url' },
    { n: Buffer.alloc(128, 0x80).toString('base64url') },
    { n: Buffer.alloc(256, 0x01).toString('base64url') },
    { n: Buffer.alloc(256, 0x80).toString('base64url'), e: 'AwEAAQ' },
  ];
  for (const [index, override] of malformedKeys.entries()) {
    const jwksKeys = [];
    const f = fixture(clientId, undefined, {}, 'invalid-material-' + index, 'invalid-material-' + index, { jwksKeys });
    jwksKeys.push({ ...f.jwk, ...override });
    const provider = await createOidcAuthorizationCodeProvider(f);
    try {
      assert.equal(await provider.healthCheck(), false, 'invalid RSA key material must fail health check: ' + index);
    } finally {
      await provider.close();
    }
  }
});



test('OIDC provider refreshes cached JWKS when a rotated signing key appears', async () => {
  const jwksKeys = [];
  const options = { jwksKeys };
  const f = fixture(clientId, undefined, {}, 'old-rotated-key', 'new-rotated-key', options);
  const rotated = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rotatedJwk = {
    ...rotated.publicKey.export({ format: 'jwk' }),
    kid: 'new-rotated-key',
    use: 'sig',
    alg: 'RS256',
  };
  jwksKeys.push(f.jwk);
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), true);
    jwksKeys.splice(0, jwksKeys.length, rotatedJwk);
    options.signingPrivateKey = rotated.privateKey;
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const result = await provider.completeLogin({ code: 'synthetic-code', state });
    assert.equal(result.identity.subject, 'synthetic-subject');
    assert.equal(f.requests.filter(request => request.url === issuer + '/jwks').length, 2);
  } finally {
    await provider.close();
  }
});

test('OIDC unknown signing key forces a JWKS refresh before rejection', async () => {
  const f = fixture(clientId, undefined, {}, 'known-key', 'unknown-key');
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), true);
    const before = f.requests.filter(request => request.url === issuer + '/jwks').length;
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    await assert.rejects(provider.completeLogin({ code: 'synthetic-code', state }), { code: 'INVALID_OIDC_TOKEN' });
    const after = f.requests.filter(request => request.url === issuer + '/jwks').length;
    assert.equal(after, before + 1);
  } finally {
    await provider.close();
  }
});


test('OIDC revocation removes the local session when the upstream endpoint fails', async () => {
  const f = fixture(clientId, undefined, {}, 'revocation-key', 'revocation-key', {
    revocationEndpoint: true,
  });
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const completed = await provider.completeLogin({ code: 'synthetic-code', state });
    const sessionKey = [...f.sessions.keys()][0];
    await assert.rejects(
      () => provider.revokeSession(completed.sessionToken),
      { code: 'OIDC_PROVIDER_UNAVAILABLE' },
    );
    assert.equal(f.sessions.has(sessionKey), false, 'local session must be deleted despite upstream revocation failure');
  } finally {
    await provider.close();
  }
});


test('OIDC revocation drains a failed provider response before returning', async () => {
  let bodyCancelled = false;
  const f = fixture(clientId, undefined, {}, 'revocation-drain-key', 'revocation-drain-key', {
    revocationEndpoint: true,
    revocationResponse: () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(new TextEncoder().encode('synthetic provider error')); },
      cancel() { bodyCancelled = true; },
    }), { status: 503 }),
  });
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    const login = await provider.beginLogin();
    const state = new URL(login.authorizationUrl).searchParams.get('state');
    const completed = await provider.completeLogin({ code: 'synthetic-code', state });
    await assert.rejects(
      () => provider.revokeSession(completed.sessionToken),
      { code: 'OIDC_PROVIDER_UNAVAILABLE' },
    );
    assert.equal(bodyCancelled, true, 'failed provider response body must be cancelled');
    assert.equal(f.sessions.size, 0, 'local session must remain revoked');
  } finally {
    await provider.close();
  }
});


test('OIDC JWKS rejects signing keys with incompatible key operations', async () => {
  const jwksKeys = [];
  const f = fixture(clientId, undefined, {}, 'invalid-key-ops', 'invalid-key-ops', { jwksKeys });
  jwksKeys.push({ ...f.jwk, key_ops: ['encrypt'] });
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await provider.close();
  }
});

test('OIDC JWKS rejects private RSA key material in published signing keys', async () => {
  const jwksKeys = [];
  const f = fixture(clientId, undefined, {}, 'private-jwk-material', 'private-jwk-material', { jwksKeys });
  jwksKeys.push({ ...f.jwk, d: Buffer.alloc(32, 9).toString('base64url') });
  const provider = await createOidcAuthorizationCodeProvider(f);
  try {
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await provider.close();
  }
});
