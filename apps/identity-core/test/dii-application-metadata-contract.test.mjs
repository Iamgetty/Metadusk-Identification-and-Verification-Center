import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiIdentityStateAuthorityClient } from '../src/dii-identity-state-authority-client.mjs';

const tenantId = 'metadusk-first-party';
const token = 'state-authority-test-token-' + 'x'.repeat(32);
const applicationId = 'mdi_app_' + 'a'.repeat(32);
const organisationId = 'mdi_org_' + 'b'.repeat(32);
const ownerIdentityId = 'identity-owner-00000001';
const application = {
  applicationId, organisationId, ownerIdentityId, name: 'DII Console',
  type: 'confidential',
  redirectUris: ['https://console.example/callback'],
  scopes: ['organisation:read', 'identity:read'],
};

function clientFor(result, capture = () => {}) {
  return createDiiIdentityStateAuthorityClient({
    endpoint: 'https://dii-state.example',
    serviceToken: token,
    fetchImpl: async (url, init) => {
      capture(String(url), JSON.parse(init.body));
      return Response.json({ ok: true, result });
    },
  });
}

test('application metadata client sends only non-secret registration metadata', async () => {
  let captured;
  const client = clientFor({
    created: true,
    application: { ...application, status: 'active', version: 1, tokenVersion: 1,
      createdAt: 1798400000, updatedAt: 1798400000 },
    auditReceipt: { receiptId: 'receipt-application-0001' },
  }, (url, body) => { captured = { url, body }; });
  const result = await client.createApplicationMetadata({
    tenantId, application, idempotencyKey: 'application-create-idempotency-0001',
  });
  assert.equal(result.created, true);
  assert.match(captured.url, /createDiiApplicationMetadata$/);
  assert.deepEqual(captured.body.application, application);
  assert.doesNotMatch(JSON.stringify(captured.body), /clientSecret|secretHash|password|credential/i);
});

test('application metadata reads and lists use tenant-scoped State Authority operations', async () => {
  const client = createDiiIdentityStateAuthorityClient({
    endpoint: 'https://dii-state.example', serviceToken: token,
    fetchImpl: async url => {
      const operation = String(url).split('/').at(-1);
      if (operation === 'getDiiApplicationMetadata') return Response.json({ ok: true, result: { status: 'not_found' } });
      return Response.json({ ok: true, result: { applications: [] } });
    },
  });
  assert.deepEqual(await client.getApplicationMetadata({ tenantId, applicationId }), { status: 'not_found' });
  assert.deepEqual(await client.listApplicationMetadataForOrganisation({ tenantId, organisationId }), { applications: [] });
});

test('application metadata update and revocation require monotonic versions', async () => {
  const update = clientFor({
    updated: true,
    application: { ...application, status: 'active', version: 2, tokenVersion: 2 },
  });
  const updated = await update.updateApplicationMetadata({
    tenantId, applicationId, ownerIdentityId, expectedVersion: 1,
    patch: { name: 'DII Console v2' }, idempotencyKey: 'application-update-idempotency-0001',
  });
  assert.equal(updated.application.version, 2);

  const revoke = clientFor({ revoked: true, version: 3, tokenVersion: 3 });
  const revoked = await revoke.revokeApplicationMetadata({
    tenantId, applicationId, ownerIdentityId, expectedVersion: 2,
    idempotencyKey: 'application-revoke-idempotency-0001',
  });
  assert.equal(revoked.tokenVersion, 3);
});

test('application metadata client rejects malformed mutation responses', async () => {
  const client = clientFor({ created: true, application: { ...application, status: 'active' } });
  await assert.rejects(() => client.createApplicationMetadata({
    tenantId, application, idempotencyKey: 'application-create-idempotency-0002',
  }), /creation response is invalid/);
});
