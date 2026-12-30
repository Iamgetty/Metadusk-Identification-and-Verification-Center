import test from 'node:test';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { handleSigningRequest, keyConfiguration } from '../src/cloudflare-signing-worker.mjs';
import worker from '../src/cloudflare-worker.mjs';

function fixture() {
  const pair = generateKeyPairSync('ed25519');
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  const privateJwk = pair.privateKey.export({ format: 'jwk' });
  const kid = 'mdi-test-ed25519';
  return {
    pair, kid,
    env: {
      MDI_SIGNER_SHARED_SECRET: 'synthetic-only-shared-secret-with-entropy-123456',
      MDI_SIGNING_KEYS_JSON: JSON.stringify({
        activeKid: kid,
        keys: [{ kid, publicJwk: { ...publicJwk, kid }, privateJwk: { ...privateJwk, kid } }],
      }),
    },
  };
}

function request(path, { method = 'GET', secret, body } = {}) {
  return new Request('https://identity.example' + path, {
    method,
    headers: secret ? { 'x-mdi-signer-authorization': secret, ...(body ? { 'content-type': 'application/json' } : {}) } : {},
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

test('shared identity gateway does not expose the staging signer handler', async () => {
  let forwardedPath;
  const response = await worker.fetch(request('/internal/signing/v1/health'), {
    DII_BACKEND: {
      fetch: async upstream => {
        forwardedPath = new URL(upstream.url).pathname;
        return new Response('not found', { status: 404 });
      },
    },
  });
  assert.equal(forwardedPath, '/internal/signing/v1/health');
  assert.equal(response.status, 404);
});

test('Cloudflare signer refuses unauthenticated health and signing requests', async () => {
  const { env } = fixture();
  const health = await handleSigningRequest(request('/internal/signing/v1/health'), env, '/internal/signing/v1/health');
  const sign = await handleSigningRequest(request('/internal/signing/v1/sign', { method: 'POST', body: { kid: 'mdi-test-ed25519', signingInput: 'header.payload' } }), env, '/internal/signing/v1/sign');
  assert.equal(health.status, 401);
  assert.equal(sign.status, 401);
});

test('Cloudflare signer signs only with the active Ed25519 key and exposes public key IDs', async () => {
  const { env, pair, kid } = fixture();
  const health = await handleSigningRequest(request('/internal/signing/v1/health', { secret: env.MDI_SIGNER_SHARED_SECRET }), env, '/internal/signing/v1/health');
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: 'ready', activeKid: kid, keyIds: [kid] });

  const signingInput = 'eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6Im1kaS10ZXN0LWVkMjU1MTkifQ.eyJzdWIiOiJzeW50aGV0aWMifQ';
  const response = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: env.MDI_SIGNER_SHARED_SECRET, body: { kid, signingInput },
  }), env, '/internal/signing/v1/sign');
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.kid, kid);
  assert.equal(verify(null, Buffer.from(signingInput), pair.publicKey, Buffer.from(result.signature, 'base64url')), true);
});

test('Cloudflare signer rejects wrong key IDs, malformed inputs and oversized bodies', async () => {
  const { env, kid } = fixture();
  const auth = env.MDI_SIGNER_SHARED_SECRET;
  const wrongKey = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: auth, body: { kid: 'attacker-key', signingInput: 'a'.repeat(30) },
  }), env, '/internal/signing/v1/sign');
  assert.equal(wrongKey.status, 400);
  const malformed = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: auth, body: { kid, signingInput: 'not a compact signing input' },
  }), env, '/internal/signing/v1/sign');
  assert.equal(malformed.status, 400);
  const oversized = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: auth, body: { kid, signingInput: 'a'.repeat(40000) },
  }), env, '/internal/signing/v1/sign');
  assert.equal(oversized.status, 413);
});

test('Cloudflare signer fails readiness when private and public key material do not match', async () => {
  const { env } = fixture();
  const other = generateKeyPairSync('ed25519');
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  config.keys[0].privateJwk = { ...other.privateKey.export({ format: 'jwk' }), kid: config.activeKid };
  const broken = { ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(config) };
  const response = await handleSigningRequest(request('/internal/signing/v1/health', { secret: env.MDI_SIGNER_SHARED_SECRET }), broken, '/internal/signing/v1/health');
  assert.equal(response.status, 503);
});

test('Cloudflare signer retains previous public keys during rotation but signs only with the new active key', async () => {
  const { env, pair: previousPair, kid: previousKid } = fixture();
  const nextPair = generateKeyPairSync('ed25519');
  const nextKid = 'mdi-next-ed25519';
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  config.activeKid = nextKid;
  config.keys = [
    { kid: previousKid, publicJwk: { ...previousPair.publicKey.export({ format: 'jwk' }), kid: previousKid } },
    { kid: nextKid, publicJwk: { ...nextPair.publicKey.export({ format: 'jwk' }), kid: nextKid }, privateJwk: { ...nextPair.privateKey.export({ format: 'jwk' }), kid: nextKid } },
  ];
  const rotatedEnv = { ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(config) };
  const health = await handleSigningRequest(request('/internal/signing/v1/health', { secret: env.MDI_SIGNER_SHARED_SECRET }), rotatedEnv, '/internal/signing/v1/health');
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: 'ready', activeKid: nextKid, keyIds: [previousKid, nextKid] });

  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: nextKid })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({ sub: 'synthetic' })).toString('base64url');
  const signingInput = `${header}.${claims}`;
  const response = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: env.MDI_SIGNER_SHARED_SECRET, body: { kid: nextKid, signingInput },
  }), rotatedEnv, '/internal/signing/v1/sign');
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(verify(null, Buffer.from(signingInput), nextPair.publicKey, Buffer.from(result.signature, 'base64url')), true);

  const previousKeyAttempt = await handleSigningRequest(request('/internal/signing/v1/sign', {
    method: 'POST', secret: env.MDI_SIGNER_SHARED_SECRET, body: { kid: previousKid, signingInput },
  }), rotatedEnv, '/internal/signing/v1/sign');
  assert.equal(previousKeyAttempt.status, 400);
});

test('Cloudflare signer rejects non-canonical Ed25519 JWK coordinates before use', () => {
  const { env } = fixture();
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  config.keys[0].publicJwk.x = 'A'.repeat(42) + 'B';
  const invalidPublic = { ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(config) };
  assert.equal(keyConfiguration(invalidPublic), null);

  const privateConfig = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  privateConfig.keys[0].privateJwk.d = 'A'.repeat(42) + 'B';
  const invalidPrivate = { ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(privateConfig) };
  assert.equal(keyConfiguration(invalidPrivate), null);
});

test('dedicated DII signer proxies to AWS KMS and independently verifies the returned signature', async () => {
  const { pair, kid } = fixture();
  const auth = 'synthetic-dii-state-authority-shared-secret-123456789';
  const kmsAuth = 'synthetic-dii-kms-signer-authorization-secret-123456789';
  const publicJwk = { ...pair.publicKey.export({ format: 'jwk' }), kid };
  const calls = [];
  const fetchImpl = async (input, init = {}) => {
    const url = new URL(input);
    calls.push({ path: url.pathname, authorization: init.headers?.['x-dii-kms-signer-authorization'], redirect: init.redirect });
    assert.equal(url.hostname, 'xia3xt1i1j.execute-api.eu-north-1.amazonaws.com');
    assert.equal(init.headers?.['x-dii-kms-signer-authorization'], kmsAuth);
    if (url.pathname.endsWith('/health')) {
      return Response.json({ status: 'ready', provider: 'aws-kms', activeKid: kid, keyIds: [kid] });
    }
    if (url.pathname.endsWith('/keys')) {
      return Response.json({ keys: [{ kid, publicJwk }] });
    }
    const body = JSON.parse(init.body);
    return Response.json({
      kid,
      signature: sign(null, Buffer.from(body.signingInput), pair.privateKey).toString('base64url'),
    });
  };
  const env = {
    DII_STATE_AUTHORITY_SHARED_SECRET: auth,
    DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
    DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
  };
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const dedicated = createDiiSigningWorker({ fetchImpl });
  const health = await dedicated.fetch(request('/internal/signing/v1/health', { secret: auth }), env);
  assert.equal(health.status, 200);
  assert.equal((await health.json()).provider, 'aws-kms');

  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({ sub: 'synthetic-dii-test' })).toString('base64url');
  const signingInput = header + '.' + claims;
  const signed = await dedicated.fetch(request('/internal/signing/v1/sign', {
    method: 'POST', secret: auth, body: { kid, signingInput },
  }), env);
  assert.equal(signed.status, 200);
  const result = await signed.json();
  assert.equal(verify(null, Buffer.from(signingInput), pair.publicKey, Buffer.from(result.signature, 'base64url')), true);
  assert.deepEqual(calls.map(call => call.path), [
    '/prod/internal/signing/v1/health',
    '/prod/internal/signing/v1/keys',
    '/prod/internal/signing/v1/sign',
  ]);
  assert.ok(calls.every(call => call.authorization === kmsAuth));
  assert.ok(calls.every(call => call.redirect === 'error'), 'every KMS request must reject redirects');
});

test('dedicated DII signer fails closed without KMS configuration and never falls back to a Worker-held JWK', async () => {
  const auth = 'synthetic-dii-state-authority-shared-secret-123456789';
  let nativeCalls = 0;
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const dedicated = createDiiSigningWorker({ fetchImpl: async () => {
    throw new Error('unexpected external fetch');
  } });
  const env = {
    DII_STATE_AUTHORITY_SHARED_SECRET: auth,
    DII_NATIVE_SIGNER: { fetch: async () => { nativeCalls += 1; return Response.json({ status: 'ready' }); } },
    DII_NATIVE_SIGNER_AUTHORIZATION: 'synthetic-native-signer-shared-secret-123456789',
  };
  const response = await dedicated.fetch(
    request('/internal/signing/v1/health', { secret: auth }), env,
  );
  assert.equal(response.status, 503);
  assert.equal(nativeCalls, 0);
});

test('dedicated DII signer reports which KMS endpoint has a transport failure without exposing upstream details', async () => {
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const auth = 'qualification-test-'.repeat(4);
  const kmsAuth = 'kms-test-auth-'.repeat(5);
  for (const [path, expected] of [
    ['/health', 'kms_health_transport_network_error'],
    ['/keys', 'kms_keys_transport_network_error'],
    ['/sign', 'kms_sign_transport_network_error'],
  ]) {
    const dedicated = createDiiSigningWorker({ fetchImpl: async input => {
      const url = new URL(input);
      if (url.pathname.endsWith(path)) throw new TypeError('synthetic network failure with private detail');
      if (url.pathname.endsWith('/health')) {
        return Response.json({ status: 'ready', provider: 'aws-kms', activeKid: 'dii-key', keyIds: ['dii-key'] });
      }
      if (url.pathname.endsWith('/keys')) {
        return Response.json({ keys: [{ kid: 'dii-key', publicJwk: {
          kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43), use: 'sig', alg: 'EdDSA', kid: 'dii-key',
        } }] });
      }
      return Response.json({ kid: 'dii-key', signature: 'A'.repeat(86) });
    } });
    const routePath = path === '/health' ? '/health' : path === '/keys' ? '/keys' : '/sign';
    const signingInput = [
      Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'dii-key' })).toString('base64url'),
      Buffer.from(JSON.stringify({ sub: 'synthetic-dii-qualification' })).toString('base64url'),
    ].join('.');
    const response = await dedicated.fetch(new Request(
      `https://dii-signer.example/internal/signing/v1${routePath}`,
      {
        method: routePath === '/sign' ? 'POST' : 'GET',
        headers: {
          'x-dii-qualification-authorization': auth,
          ...(routePath === '/sign' ? { 'content-type': 'application/json' } : {}),
        },
        ...(routePath === '/sign' ? { body: JSON.stringify({ kid: 'dii-key', signingInput }) } : {}),
      },
    ), {
      DII_QUALIFICATION_SHARED_SECRET: auth,
      DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
      DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
    });
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.equal(body.diagnostic, expected);
    assert.equal(JSON.stringify(body).includes('private detail'), false);
  }
});

test('dedicated DII signer classifies timeout and unknown transport failures without exposing error details', async () => {
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const auth = 'qualification-test-'.repeat(4);
  const kmsAuth = 'kms-test-auth-'.repeat(5);
  for (const [failure, expected] of [
    [new DOMException('private timeout detail', 'TimeoutError'), 'kms_health_transport_timeout_error'],
    [Object.assign(new Error('private unknown detail'), { name: 'PrivateProviderError' }), 'kms_health_transport_unknown_error'],
  ]) {
    const dedicated = createDiiSigningWorker({ fetchImpl: async () => { throw failure; } });
    const response = await dedicated.fetch(new Request(
      'https://dii-signer.example/internal/signing/v1/health',
      { headers: { 'x-dii-qualification-authorization': auth } },
    ), {
      DII_QUALIFICATION_SHARED_SECRET: auth,
      DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
      DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
    });
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.equal(body.diagnostic, expected);
    assert.equal(JSON.stringify(body).includes('private'), false);
  }
});

test('dedicated DII signer rejects KMS responses whose declared provider is not AWS KMS', async () => {
  const auth = 'synthetic-dii-state-authority-shared-secret-123456789';
  const kmsAuth = 'synthetic-dii-kms-signer-authorization-secret-123456789';
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const dedicated = createDiiSigningWorker({ fetchImpl: async () =>
    Response.json({ status: 'ready', provider: 'cloudflare-worker', activeKid: 'dii-key', keyIds: ['dii-key'] }) });
  const response = await dedicated.fetch(
    request('/internal/signing/v1/health', { secret: auth }),
    {
      DII_STATE_AUTHORITY_SHARED_SECRET: auth,
      DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
      DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
    },
  );
  assert.equal(response.status, 503);
});

test('Cloudflare signer rejects private keys for inactive rotation keys', () => {
  const { env } = fixture();
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  const previous = generateKeyPairSync('ed25519');
  config.keys.unshift({
    kid: 'mdi-previous-ed25519',
    publicJwk: { ...previous.publicKey.export({ format: 'jwk' }), kid: 'mdi-previous-ed25519' },
    privateJwk: { ...previous.privateKey.export({ format: 'jwk' }), kid: 'mdi-previous-ed25519' },
  });
  assert.equal(keyConfiguration({ ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(config) }), null);
});

test('Cloudflare signer rejects unknown configuration and JWK metadata fields', () => {
  const { env } = fixture();
  const config = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  config.unexpected = true;
  assert.equal(keyConfiguration({ ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(config) }), null);

  const jwkConfig = JSON.parse(env.MDI_SIGNING_KEYS_JSON);
  jwkConfig.keys[0].privateJwk.alg = 'HS256';
  assert.equal(keyConfiguration({ ...env, MDI_SIGNING_KEYS_JSON: JSON.stringify(jwkConfig) }), null);
});

test('dedicated DII signer rejects encoded path separators and unsupported methods', async () => {
  const { env } = fixture();
  const dedicated = (await import('../cloudflare/dii-signing-worker.mjs')).default;
  const encodedPath = await dedicated.fetch(
    new Request('https://dii-signer.example/internal%2fsigning/v1/health'),
    env,
  );
  assert.equal(encodedPath.status, 400);

  const wrongMethod = await dedicated.fetch(
    request('/internal/signing/v1/health', { method: 'POST', secret: env.MDI_SIGNER_SHARED_SECRET }),
    env,
  );
  assert.equal(wrongMethod.status, 405);
});


test('dedicated DII signer accepts isolated credentials without breaking existing credentials', async () => {
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const legacySigner = 'synthetic-legacy-signer-secret-with-sufficient-entropy-123';
  const isolatedSigner = 'synthetic-isolated-signer-secret-with-sufficient-entropy-456';
  const legacyQualification = 'synthetic-legacy-qualification-secret-with-sufficient-entropy-123';
  const isolatedQualification = 'synthetic-isolated-qualification-secret-with-sufficient-entropy-456';
  const kmsAuth = 'synthetic-kms-auth-secret-with-sufficient-entropy-123456789';
  const worker = createDiiSigningWorker({
    fetchImpl: async () => Response.json({
      status: 'ready', provider: 'aws-kms', activeKid: 'dii-test-key', keyIds: ['dii-test-key'],
    }),
  });
  const env = {
    DII_STATE_AUTHORITY_SHARED_SECRET: legacySigner,
    DII_ISOLATED_SIGNER_SHARED_SECRET: isolatedSigner,
    DII_QUALIFICATION_SHARED_SECRET: legacyQualification,
    DII_ISOLATED_QUALIFICATION_SHARED_SECRET: isolatedQualification,
    DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
    DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
  };
  const call = async (header, value) => worker.fetch(new Request(
    'https://dii-signer.example/internal/signing/v1/health',
    { headers: { [header]: value } },
  ), env);

  for (const secret of [legacySigner, isolatedSigner]) {
    assert.equal((await call('x-mdi-signer-authorization', secret)).status, 200);
  }
  for (const secret of [legacyQualification, isolatedQualification]) {
    assert.equal((await call('x-dii-qualification-authorization', secret)).status, 200);
  }
  assert.equal((await call('x-mdi-signer-authorization', 'x'.repeat(64))).status, 401);
  assert.equal((await call('x-dii-qualification-authorization', 'x'.repeat(64))).status, 401);
});


test('dedicated DII signer classifies allowlisted DNS, TLS and connection causes without leaking provider codes', async () => {
  const { createDiiSigningWorker } = await import('../cloudflare/dii-signing-worker.mjs');
  const auth = 'qualification-test-'.repeat(4);
  const kmsAuth = 'kms-test-auth-'.repeat(5);
  const cases = [
    ['ENOTFOUND', 'dns'],
    ['EAI_AGAIN', 'dns'],
    ['CERT_HAS_EXPIRED', 'tls'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', 'tls'],
    ['ECONNREFUSED', 'connection'],
    ['ECONNRESET', 'connection'],
  ];
  for (const [privateCode, safeClass] of cases) {
    const dedicated = createDiiSigningWorker({ fetchImpl: async () => {
      throw Object.assign(new TypeError('private upstream diagnostic'), {
        cause: Object.assign(new Error('private nested diagnostic'), { code: privateCode }),
      });
    } });
    const response = await dedicated.fetch(new Request(
      'https://dii-signer.example/internal/signing/v1/health',
      { headers: { 'x-dii-qualification-authorization': auth } },
    ), {
      DII_QUALIFICATION_SHARED_SECRET: auth,
      DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
      DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
    });
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.equal(body.diagnostic, `kms_health_transport_${safeClass}_error`);
    assert.equal(JSON.stringify(body).includes(privateCode), false);
    assert.equal(JSON.stringify(body).includes('private'), false);
  }
});


test('isolated DII signer keeps redirect rejection enabled in code and Worker compatibility settings', async () => {
  const [source, config] = await Promise.all([
    readFile(new URL('../cloudflare/dii-signing-worker.mjs', import.meta.url), 'utf8'),
    readFile(new URL('../wrangler.dii-signer-isolated.toml', import.meta.url), 'utf8'),
  ]);
  assert.match(source, /redirect:\s*'error'/);
  assert.match(config, /compatibility_flags\s*=\s*\[[^\]]*['\"]fetch_redirect_error['\"]/);
});


test('production DII signer config is private and uses only the KMS signing path', async () => {
  const config = await readFile(new URL('../wrangler.dii-signer.toml', import.meta.url), 'utf8');
  assert.match(config, /^workers_dev\\s*=\\s*false$/m);
  assert.match(config, /compatibility_flags\\s*=\\s*\\[[^\\]]*fetch_redirect_error/);
  assert.match(config, /DII_KMS_SIGNER_URL\\s*=\\s*"https:\\/\\/xia3xt1i1j\\.execute-api\\.eu-north-1\\.amazonaws\\.com\\/prod"/);
  assert.doesNotMatch(config, /DII_NATIVE_SIGNER|MDI_SIGNING_KEYS_JSON|\\[\\[services\\]\\]/);
});
