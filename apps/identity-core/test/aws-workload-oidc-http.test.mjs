import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

async function withServer(t, awsWorkloadOidc) {
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {},
    awsWorkloadOidc,
    logger: () => {},
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return 'http://127.0.0.1:' + server.address().port;
}

test('AWS workload OIDC token endpoint awaits cryptographic Access assertion validation', async t => {
  let receivedAssertion;
  const base = await withServer(t, {
    discoveryPath: '/aws-email-oidc/.well-known/openid-configuration',
    jwksPath: '/aws-email-oidc/jwks',
    tokenPath: '/aws-email-oidc/token',
    issueToken: async assertion => {
      receivedAssertion = assertion;
      if (assertion !== 'verified-access-assertion') {
        throw Object.assign(new Error('Cloudflare Access workload authentication failed.'), {
          code: 'INVALID_CLIENT', status: 401,
        });
      }
      return { id_token: 'signed-workload-token', expires_in: 120 };
    },
  });
  const response = await fetch(base + '/aws-email-oidc/token', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'cf-access-jwt-assertion': 'verified-access-assertion',
    },
    body: JSON.stringify({ grant_type: 'client_credentials' }),
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { id_token: 'signed-workload-token', expires_in: 120 });
  assert.equal(receivedAssertion, 'verified-access-assertion');
});

test('AWS workload OIDC token endpoint maps invalid Access assertions to 401', async t => {
  const base = await withServer(t, {
    discoveryPath: '/aws-email-oidc/.well-known/openid-configuration',
    jwksPath: '/aws-email-oidc/jwks',
    tokenPath: '/aws-email-oidc/token',
    issueToken: async () => {
      throw Object.assign(new Error('Cloudflare Access workload authentication failed.'), {
        code: 'INVALID_CLIENT', status: 401,
      });
    },
  });
  const response = await fetch(base + '/aws-email-oidc/token', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials' }),
  });
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), {
    error: { code: 'invalid_client', message: 'The request could not be completed.' },
  });
});

test('AWS workload OIDC token endpoint maps signing-key outages to 503 without leaking details', async t => {
  const base = await withServer(t, {
    discoveryPath: '/aws-email-oidc/.well-known/openid-configuration',
    jwksPath: '/aws-email-oidc/jwks',
    tokenPath: '/aws-email-oidc/token',
    issueToken: async () => {
      throw Object.assign(new Error('private upstream detail'), {
        code: 'ACCESS_KEY_UNAVAILABLE', status: 503,
      });
    },
  });
  const response = await fetch(base + '/aws-email-oidc/token', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials' }),
  });
  assert.equal(response.status, 503);
  const payload = await response.json();
  assert.equal(payload.error.code, 'internal_error');
  assert.equal(payload.error.message, 'The request could not be completed.');
  assert.equal(JSON.stringify(payload).includes('private upstream detail'), false);
});
