import test from 'node:test';
import assert from 'node:assert/strict';
import { createCustomerMetadataStore } from '../adapters/mis-customer-metadata-store.mjs';

const tenantId = 'mdi-mis-socket-test';
const token = 'synthetic-mis-service-token-'.padEnd(48, 'x');
const env = { IDENTITY_MIS_API_URL: 'https://mis.example.test', IDENTITY_MIS_API_TOKEN: token };

function json(payload) {
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

test('MIS socket requires explicit HTTPS endpoint and secret-manager token', () => {
  assert.throws(() => createCustomerMetadataStore({ tenantId, env: {}, fetchImpl: async () => json({}) }), /IDENTITY_MIS_API_URL/);
  assert.throws(() => createCustomerMetadataStore({ tenantId, env: { ...env, IDENTITY_MIS_API_TOKEN: 'short' }, fetchImpl: async () => json({}) }), /secret manager/);
  assert.throws(() => createCustomerMetadataStore({ tenantId, env: { ...env, IDENTITY_MIS_API_URL: 'http://mis.example.test' }, fetchImpl: async () => json({}) }), /HTTPS origin/);
});

test('MIS socket maps the existing DII metadata transport to the versioned MIS route', async () => {
  const calls = [];
  const provider = createCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async (url, options = {}) => {
      calls.push({ url: String(url), options });
      if (String(url).endsWith('/v1/dii/metadata/system/health')) return json({ ok: true, tenantId, result: { status: 'ready' } });
      return json({ ok: true, tenantId, result: { id: 'mdi_app_synthetic_01', status: 'active' } });
    },
  });
  assert.equal(provider.contractVersion, '1.1.0');
  assert.equal(provider.oauthState.contractVersion, '1.2.0');
  assert.equal(await provider.healthCheck({ tenantId }), true);
  const result = await provider.applications.create(
    { name: 'Synthetic app', type: 'public' }, { tenantId },
  );
  assert.equal(result.id, 'mdi_app_synthetic_01');
  assert.ok(calls[1].url.endsWith('/v1/dii/metadata/applications/create'));
  assert.equal(calls[1].options.redirect, 'error');
  assert.equal(calls[1].options.headers.authorization, 'Bearer ' + token);
  assert.equal(calls[1].options.headers['cache-control'], 'no-store');
});

test('MIS cleanup maps to the system cleanup operation', async () => {
  const calls = [];
  const provider = createCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async (url, options = {}) => {
      calls.push({ url: String(url), options });
      if (String(url).endsWith('/v1/dii/metadata/system/health')) return json({ ok: true, tenantId, result: { status: 'ready' } });
      return json({ ok: true, tenantId, result: { deleted: 0 } });
    },
  });
  const result = await provider.cleanupExpired({ tenantId });
  assert.deepEqual(result, { deleted: 0 });
  assert.ok(calls[0].url.endsWith('/v1/dii/metadata/system/cleanupExpired'));
  assert.deepEqual(JSON.parse(calls[0].options.body), { tenantId, args: [] });
});

test('MIS secret-provider-only operations fail closed without sending requests', async () => {
  let requests = 0;
  const provider = createCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => { requests += 1; return json({ ok: true, tenantId, result: true }); },
  });
  const operations = [
    () => provider.applications.authenticate({ id: 'app_00000001' }, { tenantId }),
    () => provider.applications.rotate({ id: 'app_00000001' }, { tenantId }),
    () => provider.serviceIdentities.authenticate({ id: 'svc_00000001' }, { tenantId }),
    () => provider.serviceIdentities.rotate({ id: 'svc_00000001' }, { tenantId }),
  ];
  for (const operation of operations) {
    await assert.rejects(operation, error => error.code === 'MIS_SECRET_PROVIDER_REQUIRED');
  }
  assert.equal(requests, 0);
});

test('MIS socket blocks secrets before any request leaves DII', async () => {
  let requests = 0;
  const provider = createCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => { requests += 1; return json({ ok: true, tenantId, result: true }); },
  });
  await assert.rejects(provider.applications.create(
    { name: 'Synthetic confidential app', clientSecretHash: 'synthetic-verifier' },
    { tenantId },
  ), /unavailable or returned an invalid response/);
  assert.equal(requests, 0);
});

test('MIS socket fails closed on unhealthy service and tenant mismatch', async () => {
  const provider = createCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => json({ ok: false, ready: false, tenantId }),
  });
  assert.equal(await provider.healthCheck({ tenantId }), false);
  assert.throws(() => provider.applications.list({}, { tenantId: 'another-tenant' }), /tenant context mismatch/);
});
