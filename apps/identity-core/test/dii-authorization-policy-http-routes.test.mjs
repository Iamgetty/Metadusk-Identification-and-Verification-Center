import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

async function withServer(t, options, run) {
  const server = createIdentityHttpServer({ logger() {}, ...options });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) =>
    server.close(error => error ? reject(error) : resolve())));
  const token = 'session-token-'.padEnd(48, 'x');
  await run('http://127.0.0.1:' + server.address().port, token);
}

test('DII authorization policy GET and PUT are tenant-scoped, authorized and idempotent', async t => {
  const calls = [];
  const policy = {
    async find(organisationId) {
      calls.push(['find', organisationId]);
      return { status: 'found', policy: { version: 3, rules: [] } };
    },
    async replace(value) {
      calls.push(['replace', value]);
      return { status: 'updated', policy: { version: 4, rules: value.rules } };
    },
  };
  const serverOptions = {
    identityService: {},
    authenticationService: {
      async authenticate() {
        return { identity: { id: 'mdi_identity_1234567890', status: 'active' }, authTime: new Date().toISOString() };
      },
    },
    applicationRegistry: {},
    organisationRegistry: {},
    organisationService: {},
    serviceIdentityRegistry: {},
    authorizationService: { async decide() { return { allowed: true }; }, catalogue() { return {}; } },
    authorizationPolicyRegistry: policy,
  };
  await withServer(t, serverOptions, async (origin, token) => {
    const path = '/v1/organisations/mdi_org_1234567890/authorization-policy';
    const get = await fetch(origin + path, { headers: { authorization: 'Bearer ' + token } });
    assert.equal(get.status, 200);
    assert.equal((await get.json()).policy.policy.version, 3);
    const invalid = await fetch(origin + path, {
      method: 'PUT',
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify({ expectedVersion: 3, rules: [] }),
    });
    assert.equal(invalid.status, 400);
    const put = await fetch(origin + path, {
      method: 'PUT',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
        'idempotency-key': 'policy-update-request-0001',
      },
      body: JSON.stringify({
        expectedVersion: 3,
        rules: [{ subjectType: 'identity', subjectId: 'mdi_identity_1234567890', permission: 'identity:read', effect: 'allow' }],
      }),
    });
    assert.equal(put.status, 200);
    assert.equal(calls[0][0], 'find');
    assert.equal(calls[1][0], 'replace');
    assert.equal(calls[1][1].organisationId, 'mdi_org_1234567890');
    assert.equal(calls[1][1].ownerIdentityId, 'mdi_identity_1234567890');
    assert.equal(calls[1][1].idempotencyKey, 'policy-update-request-0001');
  });
});

test('DII authorization policy routes fail closed without policy provider or permission', async t => {
  const base = {
    identityService: {},
    authenticationService: { async authenticate() { return { identity: { id: 'mdi_identity_1234567890' } }; } },
    applicationRegistry: {}, organisationRegistry: {}, organisationService: {}, serviceIdentityRegistry: {},
    authorizationService: { async decide() { return { allowed: false }; }, catalogue() { return {}; } },
  };
  await withServer(t, base, async (origin, token) => {
    const response = await fetch(origin + '/v1/organisations/mdi_org_1234567890/authorization-policy', {
      headers: { authorization: 'Bearer ' + token },
    });
    assert.equal(response.status, 403);
  });
});
