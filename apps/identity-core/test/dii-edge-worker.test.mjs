import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../cloudflare/dii-edge-worker.mjs';

test('DII edge liveness is local and does not require an origin', async () => {
  const response = await worker.fetch(new Request('https://dii.example/health/live'), {});
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { service: 'metadusk-dii-edge', status: 'alive' });
});

test('DII edge readiness fails closed when its private backend binding is absent', async () => {
  const response = await worker.fetch(new Request('https://dii.example/health/ready'), {});
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    service: 'metadusk-dii-edge',
    status: 'not_ready',
    backends: { dii: 'unavailable' },
  });
});

test('DII application traffic uses only the dedicated DII backend and preserves its session cookie', async () => {
  let observed;
  let stateAuthorityCalled = false;
  const env = {
    DII_BACKEND: { fetch: async request => {
      observed = request;
      return Response.json({ ok: true }, { status: 200 });
    } },
    DII_STATE_AUTHORITY: { fetch: async () => {
      stateAuthorityCalled = true;
      return new Response('wrong route');
    } },
  };
  const response = await worker.fetch(new Request('https://dii.example/v1/identities/me?view=summary', {
    headers: {
      authorization: 'Bearer synthetic-mas-session',
      cookie: '__Host-mas_session=synthetic-session',
    },
  }), env);

  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).origin, 'http://metadusk-dii-backend.internal');
  assert.equal(new URL(observed.url).pathname, '/v1/identities/me');
  assert.equal(new URL(observed.url).search, '?view=summary');
  assert.equal(observed.headers.get('authorization'), 'Bearer synthetic-mas-session');
  assert.equal(observed.headers.get('cookie'), '__Host-mas_session=synthetic-session');
  assert.equal(observed.headers.get('x-forwarded-host'), 'dii.example');
  assert.equal(stateAuthorityCalled, false);
});

test('State Authority traffic uses only its service binding and strips browser cookies both ways', async () => {
  let observed;
  let backendCalled = false;
  const token = 'synthetic-state-authority-token-' + 'x'.repeat(32);
  const env = {
    DII_BACKEND: { fetch: async () => {
      backendCalled = true;
      return new Response('wrong DII fallback');
    } },
    DII_STATE_AUTHORITY: { fetch: async request => {
      observed = request;
      return new Response(JSON.stringify({ ok: true, result: { status: 'ready' } }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'set-cookie': '__Host-state=must-not-cross; Secure; HttpOnly; Path=/',
        },
      });
    } },
  };
  const response = await worker.fetch(new Request(
    'https://dii.example/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState',
    {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        cookie: '__Host-mas_session=must-not-cross',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ tenantId: 'metadusk.dii.first-party' }),
    },
  ), env);

  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).origin, 'http://metadusk-dii-state-authority.internal');
  assert.equal(new URL(observed.url).pathname, '/v1/dii/identity-state/healthCheckDiiIdentityState');
  assert.equal(observed.headers.get('authorization'), 'Bearer ' + token);
  assert.equal(observed.headers.has('cookie'), false);
  assert.equal(response.headers.has('set-cookie'), false);
  assert.equal(backendCalled, false);
  assert.deepEqual(await response.json(), { ok: true, result: { status: 'ready' } });
});

test('missing State Authority binding fails closed without falling back to DII', async () => {
  let backendCalled = false;
  const env = {
    DII_BACKEND: { fetch: async () => {
      backendCalled = true;
      return new Response('wrong fallback');
    } },
  };
  const response = await worker.fetch(new Request(
    'https://dii.example/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState',
    {
      method: 'POST',
      headers: { authorization: 'Bearer synthetic-token', 'content-type': 'application/json' },
      body: JSON.stringify({ tenantId: 'metadusk.dii.first-party' }),
    },
  ), env);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    service: 'metadusk-dii-edge',
    status: 'not_ready',
    reason: 'state_authority_binding_missing',
  });
  assert.equal(backendCalled, false);
});

test('State Authority route permits only POST and the fixed signer qualification GET without query strings', async () => {
  let calls = 0;
  const env = { DII_STATE_AUTHORITY: { fetch: async () => {
    calls += 1;
    return Response.json({ ok: true, result: {} });
  } } };
  const requests = [
    new Request('https://dii.example/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState'),
    new Request('https://dii.example/internal/dii-state-authority/v1/dii/identity-state/healthCheckDiiIdentityState?tenant=other', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    }),
    new Request('https://dii.example/internal/dii-state-authority/internal/qualification/signer?probe=1'),
  ];
  for (const request of requests) {
    assert.equal((await worker.fetch(request, env)).status, 404);
  }
  assert.equal(calls, 0);
});

test('the dedicated signer qualification path is GET-only and reaches the State Authority binding', async () => {
  let observed;
  const env = { DII_STATE_AUTHORITY: { fetch: async request => {
    observed = request;
    return Response.json({ status: 'ready' });
  } } };
  const response = await worker.fetch(new Request(
    'https://dii.example/internal/dii-state-authority/internal/qualification/signer',
  ), env);
  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).pathname, '/internal/qualification/signer');
});

test('encoded path separators and NUL are rejected before backend routing', async () => {
  let called = false;
  const env = {
    DII_BACKEND: { fetch: async () => { called = true; return new Response('unexpected'); } },
    DII_STATE_AUTHORITY: { fetch: async () => { called = true; return new Response('unexpected'); } },
  };
  for (const path of ['/v1%2Fidentities', '/internal%5Cdii-state-authority/op', '/v1/%00admin', '/v1%252Fmas/identities']) {
    const response = await worker.fetch(new Request('https://dii.example' + path), env);
    assert.equal(response.status, 400, path);
    assert.deepEqual(await response.json(), { error: 'invalid_path' });
  }
  assert.equal(called, false);
});

test('DII backend redirects are rewritten to the public DII origin', async () => {
  const env = { DII_BACKEND: { fetch: async () => new Response(null, {
    status: 302,
    headers: { location: 'http://metadusk-dii-backend.internal/login?next=%2Fhome' },
  }) } };
  const response = await worker.fetch(new Request('https://dii.example/login'), env);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), 'https://dii.example/login?next=%2Fhome');
});

test('State Authority backend failures return a generic 503 without exposing exception text', async () => {
  const env = { DII_STATE_AUTHORITY: { fetch: async () => {
    throw new Error('private token and host must not escape');
  } } };
  const response = await worker.fetch(new Request(
    'https://dii.example/internal/dii-state-authority/v1/dii/identity-state/getDiiIdentity',
    {
      method: 'POST',
      headers: { authorization: 'Bearer synthetic-token', 'content-type': 'application/json' },
      body: JSON.stringify({ tenantId: 'metadusk.dii.first-party', identityId: 'dii_prn_' + 'x'.repeat(32) }),
    },
  ), env);
  assert.equal(response.status, 503);
  const body = await response.text();
  assert.doesNotMatch(body, /private token|private host/);
  assert.match(body, /dii_state_authority_unavailable/);
});


test('public DII edge never proxies the private MAS namespace or normalized aliases', async () => {
  const paths = [
    '/v1/mas',
    '/v1/mas/identities',
    '/v1/mas/identities/',
    '/v1/mas/subjects/resolve',
    '/v1/mas/authorization/decision',
    '/v1//mas/identities',
    '/V1/MAS/identities',
    '/%76%31/mas/identities',
    '/%2576%2531/mas/identities',
    '/v%2531/mas/identities',
  ];
  for (const path of paths) {
    for (const method of ['GET', 'POST']) {
      let backendCalled = false;
      const response = await worker.fetch(new Request('https://dii.example' + path, {
        method,
        headers: { 'content-type': 'application/json' },
        ...(method === 'POST' ? { body: '{}' } : {}),
      }), {
        DII_BACKEND: { fetch: async () => {
          backendCalled = true;
          return Response.json({ incorrectlyProxied: true });
        } },
      });
      assert.equal(response.status, 404, method + ' ' + path);
      assert.deepEqual(await response.json(), { error: 'not_found' });
      assert.equal(backendCalled, false, method + ' ' + path);
    }
  }
});
