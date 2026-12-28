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

function auth() {
  return {
    async authenticate(token) {
      return token ? { identity: { id: 'mdi_identity_1234567890', status: 'active' }, authTime: new Date().toISOString() } : null;
    },
  };
}

function headers(token) {
  return { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
}

test('first-party application routes persist metadata only and require organisation scope', async t => {
  const created = [];
  const listed = [];
  let credentialCalls = 0;
  const applicationRegistry = {
    async createMetadata(value) { created.push(value); return { id: 'mdi_app_123', ...value }; },
    async listForOrganisation(id) { listed.push(id); return [{ id: 'mdi_app_123', organisationId: id }]; },
    async update(id, owner, patch) { return { id, ownerIdentityId: owner, ...patch }; },
    async revoke(id, owner) { return id === 'mdi_app_123' && owner === 'mdi_identity_1234567890'; },
    async rotate() { credentialCalls++; throw new Error('must not be called'); },
  };
  await withServer(t, {
    identityService: {}, authenticationService: auth(), applicationRegistry,
    organisationRegistry: {}, organisationService: {}, serviceIdentityRegistry: {},
    authorizationService: { async decide() { return { allowed: true }; }, catalogue() { return {}; } },
    diiFirstPartyMetadataOnly: true,
  }, async (origin, token) => {
    const noOrg = await fetch(origin + '/v1/applications', { method: 'POST', headers: headers(token), body: JSON.stringify({ name: 'Example', type: 'public' }) });
    assert.equal(noOrg.status, 400);
    const create = await fetch(origin + '/v1/applications', { method: 'POST', headers: { ...headers(token), 'idempotency-key': 'application-create-request-0001' }, body: JSON.stringify({ organisationId: 'mdi_org_1234567890', name: 'Example', type: 'public', redirectUris: ['https://client.example/callback'], scopes: ['identity:read'] }) });
    assert.equal(create.status, 201);
    assert.equal(created.length, 1);
    assert.equal(created[0].ownerIdentityId, 'mdi_identity_1234567890');
    assert.equal(created[0].organisationId, 'mdi_org_1234567890');
    const list = await fetch(origin + '/v1/applications?organisationId=mdi_org_1234567890', { headers: headers(token) });
    assert.equal(list.status, 200);
    assert.deepEqual(listed, ['mdi_org_1234567890']);
    const rotate = await fetch(origin + '/v1/applications/mdi_app_123/secret/rotate', { method: 'POST', headers: headers(token), body: '{}' });
    assert.equal(rotate.status, 410);
    assert.equal((await rotate.json()).error.code, 'credential_authority_moved');
  });
  assert.equal(credentialCalls, 0);
});

test('first-party service identity routes persist metadata and delegate credentials and policy to MAS/DII', async t => {
  const created = [];
  const calls = [];
  const serviceIdentityRegistry = {
    async listForOrganisation(id) { calls.push(['list', id]); return []; },
    async create(value) { created.push(value); return { id: 'mdi_svc_123', ...value }; },
    async update(id, owner, patch) { calls.push(['update', id, owner, patch]); return { id, ...patch }; },
    async revoke(id, owner) { calls.push(['revoke', id, owner]); return true; },
    async rotate() { calls.push(['rotate']); throw new Error('must not be called'); },
  };
  await withServer(t, {
    identityService: {}, authenticationService: auth(),
    applicationRegistry: {},
    organisationRegistry: {}, organisationService: {}, serviceIdentityRegistry,
    authorizationService: { async decide() { return { allowed: true }; }, catalogue() { return {}; } },
    diiFirstPartyMetadataOnly: true,
  }, async (origin, token) => {
    const base = '/v1/organisations/mdi_org_1234567890/service-identities';
    const create = await fetch(origin + base, { method: 'POST', headers: { ...headers(token), 'idempotency-key': 'service-create-request-0001' }, body: JSON.stringify({ name: 'Worker', description: 'Background processor' }) });
    assert.equal(create.status, 201);
    assert.equal(created[0].ownerIdentityId, 'mdi_identity_1234567890');
    assert.equal(created[0].organisationId, 'mdi_org_1234567890');
    const withScopes = await fetch(origin + base, { method: 'POST', headers: headers(token), body: JSON.stringify({ name: 'Worker', scopes: ['identity:read'] }) });
    assert.equal(withScopes.status, 400);
    const list = await fetch(origin + base, { headers: headers(token) });
    assert.equal(list.status, 200);
    const rotate = await fetch(origin + base + '/mdi_svc_123/secret/rotate', { method: 'POST', headers: headers(token), body: '{}' });
    assert.equal(rotate.status, 410);
    const scopes = await fetch(origin + base + '/mdi_svc_123/scopes', { method: 'PATCH', headers: headers(token), body: JSON.stringify({ scopes: ['identity:read'] }) });
    assert.equal(scopes.status, 410);
    const remove = await fetch(origin + base + '/mdi_svc_123', { method: 'DELETE', headers: headers(token) });
    assert.equal(remove.status, 204);
    assert.ok(calls.some(call => call[0] === 'revoke' && call[2] === 'mdi_identity_1234567890'));
    assert.equal(calls.some(call => call[0] === 'rotate'), false);
  });
});
