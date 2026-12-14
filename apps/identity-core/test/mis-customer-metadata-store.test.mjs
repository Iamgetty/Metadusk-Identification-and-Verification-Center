import test from 'node:test';
import assert from 'node:assert/strict';
import { createMisCustomerMetadataStore } from '../adapters/mis-customer-metadata-store.mjs';

const tenantId = 'mdi-conformance-mis-adapter';
const env = {
  IDENTITY_MIS_API_URL: 'https://mis.example.test',
  IDENTITY_MIS_API_TOKEN: 'mis-test-token-'.padEnd(48, 'x'),
};

function jsonResponse(payload) {
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

test('requires the explicit MIS endpoint and secret-managed token', () => {
  assert.throws(() => createMisCustomerMetadataStore({
    tenantId, env: {}, fetchImpl: async () => jsonResponse({}),
  }), /IDENTITY_MIS_API_URL/);
  assert.throws(() => createMisCustomerMetadataStore({
    tenantId, env: { ...env, IDENTITY_MIS_API_TOKEN: 'short' },
    fetchImpl: async () => jsonResponse({}),
  }), /secret manager/);
});

test('maps the DII metadata contract to the MCS MIS HTTPS API without local fallback', async () => {
  const calls = [];
  const provider = createMisCustomerMetadataStore({
    tenantId,
    env,
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      if (String(url).endsWith('/health/ready')) {
        return jsonResponse({ ready: true, tenantId });
      }
      return jsonResponse({
        tenantId,
        result: { id: 'mdi_app_conformance_123', status: 'active' },
      });
    },
  });
  assert.equal(await provider.healthCheck({ tenantId }), true);
  const context = { tenantId };
  const created = await provider.applications.create({
    name: 'Synthetic MIS conformance client',
    type: 'public',
    redirectUris: ['https://client.example.test/callback'],
  }, context);
  assert.equal(created.id, 'mdi_app_conformance_123');
  assert.match(calls[1].url, /\/v1\/metadata\/applications\/create$/);
  assert.equal(calls[1].options.redirect, 'error');
  assert.equal(calls[1].options.headers.authorization, 'Bearer ' + env.IDENTITY_MIS_API_TOKEN);
  assert.equal(calls[1].options.headers['cache-control'], 'no-store');
});

test('rejects authentication secrets and credential verifiers before sending them to MIS', async () => {
  let requests = 0;
  const provider = createMisCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => { requests += 1; return jsonResponse({ tenantId, result: true }); },
  });
  await assert.rejects(() => provider.applications.create({
    name: 'Synthetic client', type: 'confidential',
    secretHash: 'sha256:synthetic-verifier',
  }, { tenantId }), /separate approved secret provider/);
  assert.equal(requests, 0, 'credential verifier must never leave DII for MIS');
});

test('rejects tenant mismatch and unhealthy MIS rather than falling back', async () => {
  const provider = createMisCustomerMetadataStore({
    tenantId,
    env,
    fetchImpl: async () => jsonResponse({ ready: false, tenantId }),
  });
  assert.equal(await provider.healthCheck({ tenantId }), false);
  await assert.rejects(() => provider.applications.list({}, { tenantId: 'other-tenant' }),
    /tenant context mismatch/);
});
