import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityApplicationRegistry } from '../src/dii-state-authority-application-registry.mjs';

const tenantId = 'metadusk-first-party';
const application = {
  applicationId: 'mdi_app_' + 'a'.repeat(32),
  organisationId: 'mdi_org_' + 'b'.repeat(32),
  ownerIdentityId: 'identity-owner-00000001',
  name: 'DII Console', type: 'confidential',
  redirectUris: ['https://console.example/callback'],
  scopes: ['organisation:read'],
  status: 'active', version: 1, tokenVersion: 1,
  createdAt: 1798400000, updatedAt: 1798400000,
};

function provider(overrides = {}) {
  const calls = [];
  const authority = {
    async createApplicationMetadata(input) {
      calls.push(['create', input]);
      return { created: true, application: { ...input.application, status: 'active',
        version: 1, tokenVersion: 1, createdAt: 1798400000, updatedAt: 1798400000 } };
    },
    async getApplicationMetadata() { return { status: 'found', application }; },
    async listApplicationMetadataForOrganisation() { return { applications: [application] }; },
    async updateApplicationMetadata(input) {
      calls.push(['update', input]);
      return { updated: true, application: { ...application, ...input.patch, version: 2, tokenVersion: 2 } };
    },
    async revokeApplicationMetadata(input) {
      calls.push(['revoke', input]);
      return { revoked: true, version: 2, tokenVersion: 2 };
    },
    async healthCheck() { return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } }; },
    ...overrides,
  };
  return { authority, calls };
}

test('application registry creates metadata without returning or storing credentials', async () => {
  const { authority, calls } = provider();
  const registry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId });
  const result = await registry.createMetadata({
    ownerIdentityId: application.ownerIdentityId, organisationId: application.organisationId,
    name: application.name, type: application.type,
    redirectUris: application.redirectUris, scopes: application.scopes,
  });
  assert.match(result.id, /^mdi_app_[a-f0-9]{32}$/);
  assert.equal(result.clientId, result.id);
  assert.equal(result.status, 'active');
  assert.equal('clientSecret' in result, false);
  assert.equal('secretHash' in result, false);
  assert.equal(calls[0][1].tenantId, tenantId);
  assert.equal('clientSecret' in calls[0][1], false);
});

test('application registry maps tenant-scoped reads and organisation lists', async () => {
  const { authority } = provider();
  const registry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId });
  assert.equal((await registry.find(application.applicationId)).id, application.applicationId);
  assert.equal((await registry.listForOrganisation(application.organisationId)).length, 1);
});

test('application updates use optimistic versions and revocation advances token version', async () => {
  const { authority, calls } = provider();
  const registry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId });
  const updated = await registry.update(application.applicationId, application.ownerIdentityId, { name: 'Console v2' });
  assert.equal(updated.version, 2);
  assert.equal(calls.find(call => call[0] === 'update')[1].expectedVersion, 1);
  assert.equal(await registry.revoke(application.applicationId, application.ownerIdentityId), true);
  assert.equal(calls.find(call => call[0] === 'revoke')[1].expectedVersion, 1);
});

test('application credential verification and rotation fail closed to MAS', async () => {
  const { authority } = provider();
  const registry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId });
  await assert.rejects(() => registry.authenticate('client', 'secret'),
    { code: 'DII_MAS_APPLICATION_CREDENTIALS_REQUIRED' });
  await assert.rejects(() => registry.rotate(application.applicationId, application.ownerIdentityId),
    { code: 'DII_MAS_APPLICATION_CREDENTIALS_REQUIRED' });
});
