import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityServiceIdentityRegistry } from '../src/dii-state-authority-service-identity-registry.mjs';
import { DiiStateAuthorityAuthorizationPolicyRegistry } from '../src/dii-state-authority-authorization-policy-registry.mjs';
import { createDiiIdentityStateAuthorityClient } from '../src/dii-identity-state-authority-client.mjs';

const tenantId = 'metadusk-first-party';
const ownerIdentityId = 'identity-owner-00000001';
const organisationId = 'mdi_org_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const serviceIdentityId = 'mdi_svc_cccccccccccccccccccccccccccccccc';
const serviceIdentity = {
  serviceIdentityId, organisationId, ownerIdentityId, name: 'Build worker',
  description: 'CI deployment workload', status: 'active', version: 1,
  createdAt: 1798400000, updatedAt: 1798400000,
};
const policy = {
  organisationId, version: 2,
  rules: [{ subjectType: 'service', subjectId: serviceIdentityId,
    permission: 'organisation:read', effect: 'allow' }],
  updatedAt: 1798400000,
};

function authority(overrides = {}) {
  const calls = [];
  return {
    calls,
    async createServiceIdentityMetadata(input) {
      calls.push(['create', input]);
      return { created: true, serviceIdentity: { ...input.serviceIdentity,
        status: 'active', version: 1, createdAt: 1798400000, updatedAt: 1798400000 } };
    },
    async getServiceIdentityMetadata() { return { status: 'found', serviceIdentity }; },
    async listServiceIdentityMetadataForOrganisation() { return { serviceIdentities: [serviceIdentity] }; },
    async updateServiceIdentityMetadata(input) {
      calls.push(['update', input]);
      return { updated: true, serviceIdentity: { ...serviceIdentity, ...input.patch, version: 2 } };
    },
    async revokeServiceIdentityMetadata(input) {
      calls.push(['revoke', input]);
      return { revoked: true, version: input.expectedVersion + 1 };
    },
    async getAuthorizationPolicy() { return { status: 'found', policy }; },
    async updateAuthorizationPolicy(input) {
      calls.push(['policy', input]);
      return { updated: true, policy: { organisationId, version: input.expectedVersion + 1, rules: input.rules } };
    },
    async healthCheck() {
      return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } };
    },
    ...overrides,
  };
}

test('service identity registry stores only non-secret metadata and uses tenant-scoped durable operations', async () => {
  const provider = authority();
  const registry = new DiiStateAuthorityServiceIdentityRegistry({ authority: provider, tenantId });
  const created = await registry.create({
    ownerIdentityId, organisationId, name: 'Build worker', description: 'CI deployment workload', idempotencyKey: 'service-create-idem-0001',
  });
  assert.match(created.id, /^mdi_svc_[a-f0-9]{32}$/);
  assert.equal(created.status, 'active');
  assert.equal(created.subjectRef, created.id, 'DII service identity id is its immutable subject reference');
  assert.equal('clientSecret' in created, false);
  assert.equal('credential' in created, false);
  assert.equal(provider.calls[0][1].tenantId, tenantId);
  assert.equal(provider.calls[0][1].idempotencyKey, 'service-create-idem-0001');
  assert.equal((await registry.find(serviceIdentityId)).id, serviceIdentityId);
  assert.equal((await registry.listForOrganisation(organisationId)).length, 1);
});

test('service identity updates use optimistic versions and revocation is metadata-only', async () => {
  const provider = authority();
  const registry = new DiiStateAuthorityServiceIdentityRegistry({ authority: provider, tenantId });
  const updated = await registry.update(serviceIdentityId, ownerIdentityId, { name: 'Build worker v2' });
  assert.equal(updated.version, 2);
  assert.equal(provider.calls.find(call => call[0] === 'update')[1].expectedVersion, 1);
  assert.equal(await registry.revoke(serviceIdentityId, ownerIdentityId), true);
  assert.equal(provider.calls.find(call => call[0] === 'revoke')[1].expectedVersion, 1);
});

test('authorization policy registry reads and replaces policies with expected versions', async () => {
  const provider = authority();
  const registry = new DiiStateAuthorityAuthorizationPolicyRegistry({ authority: provider, tenantId });
  assert.equal((await registry.find(organisationId)).policy.version, 2);
  const rules = [{ subjectType: 'service', subjectId: serviceIdentityId,
    permission: 'organisation:read', effect: 'allow' }];
  const result = await registry.replace({ organisationId, ownerIdentityId, expectedVersion: 2, rules });
  assert.equal(result.policy.version, 3);
  assert.equal(provider.calls[0][1].expectedVersion, 2);
  assert.equal(provider.calls[0][1].tenantId, tenantId);
});

test('State Authority client exposes the versioned DII service and policy operations', async () => {
  const seen = [];
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://dii-state.example',
    serviceToken: 'state-authority-test-token-' + 'x'.repeat(32),
    fetchImpl: async (url, init) => {
      const operation = String(url).split('/').at(-1);
      seen.push(operation);
      if (operation === 'createDiiServiceIdentityMetadata') {
        const body = JSON.parse(init.body);
        return Response.json({ ok: true, result: { created: true,
          serviceIdentity: { ...body.serviceIdentity, status: 'active', version: 1 } } });
      }
      if (operation === 'getDiiAuthorizationPolicy') {
        return Response.json({ ok: true, result: { status: 'not_found' } });
      }
      return Response.json({ ok: true, result: { updated: true,
        policy: { organisationId, version: 1, rules: [] } } });
    },
  });
  const created = await client.createServiceIdentityMetadata({
    tenantId, serviceIdentity: { serviceIdentityId, organisationId, ownerIdentityId,
      name: 'Build worker', description: '' }, idempotencyKey: 'service-identity-idem-0001',
  });
  assert.equal(created.created, true);
  assert.deepEqual(await client.getAuthorizationPolicy({ tenantId, organisationId }), { status: 'not_found' });
  const updated = await client.updateAuthorizationPolicy({
    tenantId, organisationId, ownerIdentityId, expectedVersion: 0, rules: [],
    idempotencyKey: 'policy-update-idem-0001',
  });
  assert.equal(updated.policy.version, 1);
  assert.deepEqual(seen, [
    'createDiiServiceIdentityMetadata', 'getDiiAuthorizationPolicy', 'updateDiiAuthorizationPolicy',
  ]);
});


test('service identity metadata create derives a stable resource id from its idempotency key', async () => {
  const provider = authority();
  const registry = new DiiStateAuthorityServiceIdentityRegistry({ authority: provider, tenantId });
  const input = { ownerIdentityId, organisationId, name: 'Build worker', description: 'CI deployment workload',
    idempotencyKey: 'service-create-idem-0002' };
  const first = await registry.create(input);
  const second = await registry.create(input);
  assert.equal(first.id, second.id);
  assert.equal(provider.calls[0][1].idempotencyKey, provider.calls[1][1].idempotencyKey);
  await assert.rejects(() => registry.create({ ...input, idempotencyKey: 'short' }), { code: 'INVALID_IDEMPOTENCY_KEY' });
});
