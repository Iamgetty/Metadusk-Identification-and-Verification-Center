import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityClientResourceContextRegistry } from '../src/dii-state-authority-client-resource-context-registry.mjs';

const tenantId = 'tenant-first-party';
const authorityId = 'mas-production';
const clientId = 'mdi_app_' + 'a'.repeat(32);
const audience = 'https://api.example.com';
const resource = 'https://api.example.com/v1';

function fixture(overrides = {}) {
  const calls = [];
  const authority = {
    async bindClientResource(input) {
      calls.push(['bind', input]);
      return { bound: true, binding: { ...input, status: 'active' } };
    },
    async resolveClientResourceContext(input) {
      calls.push(['resolve', input]);
      return { status: 'active', ...input, organisationId: 'mdi_org_' + 'b'.repeat(32) };
    },
    async revokeClientResource(input) {
      calls.push(['revoke', input]);
      return { revoked: true, version: 2 };
    },
    async healthCheck() {
      return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } };
    },
    ...overrides,
  };
  return { registry: new DiiStateAuthorityClientResourceContextRegistry({ authority, tenantId, authorityId }), calls };
}

test('binds and resolves client/resource context using explicit MAS authority and tenant', async () => {
  const { registry, calls } = fixture();
  const binding = await registry.bind({
    clientId, audience, resource, actorIdentityId: 'identity-owner-00000001',
  });
  assert.equal(binding.clientId, clientId);
  assert.equal(calls[0][1].tenantId, tenantId);
  assert.equal(calls[0][1].authorityId, authorityId);
  assert.ok(calls[0][1].idempotencyKey.length >= 32);
  const context = await registry.resolve({ clientId, audience, resource });
  assert.equal(context.status, 'active');
  assert.equal(context.tenantId, tenantId);
  assert.equal(await registry.healthCheck(), true);
});

test('revokes with optimistic version and refuses cross-tenant lookups', async () => {
  const { registry, calls } = fixture();
  assert.equal(await registry.revoke({
    clientId, audience, resource, actorIdentityId: 'identity-owner-00000001', expectedVersion: 1,
  }), true);
  assert.equal(calls[0][1].expectedVersion, 1);
  assert.deepEqual(await registry.resolve({ tenantId: 'other-tenant', clientId, audience, resource }),
    { status: 'not_found' });
});

test('rejects non-HTTPS, credential-bearing and fragment-bearing resource URLs', async () => {
  const { registry } = fixture();
  for (const value of ['http://api.example.com', 'https://user:pass@api.example.com', 'https://api.example.com/#fragment']) {
    await assert.rejects(() => registry.resolve({ clientId, audience: value, resource }), /HTTPS URL/);
  }
});
