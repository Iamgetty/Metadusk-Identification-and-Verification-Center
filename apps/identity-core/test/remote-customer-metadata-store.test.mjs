import test from 'node:test';
import assert from 'node:assert/strict';
import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';
import { validateCustomerMetadataStore } from '../src/customer-metadata-store.mjs';

const tenantId = 'tenant-a';
const env = {
  IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.example',
  IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
};
const json = value => new Response(JSON.stringify({ ok: true, tenantId, ...value }), {
  status: 200,
  headers: { 'content-type': 'application/json' },
});

test('remote HTTP metadata provider implements the versioned customer metadata contract', () => {
  const provider = createRemoteCustomerMetadataStore({ tenantId, env, fetchImpl: async () => json({ result: null }) });
  const contract = validateCustomerMetadataStore(provider);
  assert.equal(contract.contractVersion, '1.1.0');
  assert.equal(contract.oauthStateContractVersion, '1.2.0');
});

test('remote metadata calls are tenant-bound and carry only method arguments', async () => {
  let request;
  const provider = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async (url, options) => {
      request = { url: String(url), options };
      return json({ result: { consumed: true } });
    },
  });
  const result = await provider.oauthState.consumePending('state-digest', { tenantId });
  assert.deepEqual(result, { consumed: true });
  assert.equal(request.url, 'https://metadata.customer.example/v1/dii/metadata/oauthState/consumePending');
  assert.equal(request.options.method, 'POST');
  assert.equal(request.options.redirect, 'error');
  assert.equal(request.options.headers.authorization, 'Bearer ' + env.IDENTITY_CUSTOMER_METADATA_API_TOKEN);
  assert.deepEqual(JSON.parse(request.options.body), { tenantId, args: ['state-digest'] });
});

test('remote metadata readiness is tenant-bound and requires explicit ready=true', async () => {
  const healthy = createRemoteCustomerMetadataStore({
    tenantId, env, fetchImpl: async (url, options) => { assert.equal(String(url), 'https://metadata.customer.example/v1/dii/metadata/system/health'); assert.equal(options.method, 'POST'); assert.deepEqual(JSON.parse(options.body), { tenantId, args: [] }); return json({ result: { status: 'ready' } }); },
  });
  assert.equal(await healthy.healthCheck({ tenantId }), true);
  assert.equal(await healthy.healthCheck({ tenantId: 'another-tenant' }), false);

  const unhealthy = createRemoteCustomerMetadataStore({
    tenantId, env, fetchImpl: async () => json({ result: { status: 'degraded' } }),
  });
  assert.equal(await unhealthy.healthCheck({ tenantId }), false);
});

test('remote metadata provider rejects non-HTTPS endpoints and weak API tokens', () => {
  assert.throws(() => createRemoteCustomerMetadataStore({
    tenantId, env: { ...env, IDENTITY_CUSTOMER_METADATA_API_URL: 'http://metadata.customer.example' },
  }), /HTTPS origin/);
  assert.throws(() => createRemoteCustomerMetadataStore({
    tenantId, env: { ...env, IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'short' },
  }), /at least 32 characters/);
});

test('remote metadata provider fails closed on non-JSON and invalid revocation responses', async () => {
  const invalidJson = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => new Response('not-json', { status: 200, headers: { 'content-type': 'text/plain' } }),
  });
  await assert.rejects(() => invalidJson.oauthState.getConsent('client', 'subject', { tenantId }));

  const invalidBoolean = createRemoteCustomerMetadataStore({
    tenantId, env, fetchImpl: async () => json({ result: 'false' }),
  });
  await assert.rejects(() => invalidBoolean.oauthState.isTokenRevoked('token-digest', { tenantId }));
});

test('remote metadata provider rejects a response for another tenant', async () => {
  const crossTenant = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => new Response(JSON.stringify({ tenantId: 'tenant-b', result: { secret: 'other-tenant' } }), {
      status: 200, headers: { 'content-type': 'application/json' },
    }),
  });
  await assert.rejects(() => crossTenant.applications.find('application-id', { tenantId }));
});

test('remote metadata readiness rejects responses that omit tenant identity', async () => {
  const missingTenant = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => new Response(JSON.stringify({ ok: true, ready: true }), {
      status: 200, headers: { 'content-type': 'application/json' },
    }),
  });
  assert.equal(await missingTenant.healthCheck({ tenantId }), false);
});

test('remote metadata provider rejects oversized request payloads before network I/O', async () => {
  let called = false;
  const provider = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => { called = true; return json({ result: null }); },
  });
  await assert.rejects(() => provider.applications.find('x'.repeat(1024 * 1024), { tenantId }));
  assert.equal(called, false);
});


test('remote metadata provider rejects a success response without ok=true', async () => {
  const invalidEnvelope = createRemoteCustomerMetadataStore({
    tenantId, env,
    fetchImpl: async () => new Response(JSON.stringify({ tenantId, result: { secret: 'not-trusted' } }), {
      status: 200, headers: { 'content-type': 'application/json' },
    }),
  });
  await assert.rejects(() => invalidEnvelope.applications.find('application-id', { tenantId }));
});
