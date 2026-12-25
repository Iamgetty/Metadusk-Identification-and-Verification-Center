import test from 'node:test';
import assert from 'node:assert/strict';
import { createCustomerMetadataStore } from '../adapters/http-customer-metadata-store.mjs';
import { createAccountSecurityRateLimiter } from '../adapters/http-distributed-rate-limiter.mjs';

const response = body => new Response(JSON.stringify(body), {
  status: 200, headers: { 'content-type': 'application/json' },
});

test('HTTP metadata adapter sends tenant-scoped operations to the customer API', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), options, body: JSON.parse(options.body) });
    return response({ ok: true, tenantId: 'tenant-a', result: String(url).endsWith('/system/health') ? { status: 'ready' } : false });
  };
  try {
    const provider = createCustomerMetadataStore({ env: {
      IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
    }});
    assert.equal(await provider.oauthState.isTokenRevoked('opaque-token', { tenantId: 'tenant-a' }), false);
    assert.equal(await provider.healthCheck({ tenantId: 'tenant-a' }), true);
    assert.equal(calls[0].url, 'https://metadata.customer.test/v1/dii/metadata/oauthState/isTokenRevoked');
    assert.equal(calls[0].options.headers.authorization, 'Bearer ' + 'x'.repeat(48));
    assert.deepEqual(calls[0].body, { tenantId: 'tenant-a', args: ['opaque-token'] });
  } finally { globalThis.fetch = originalFetch; }
});

test('HTTP metadata adapter rejects non-HTTPS endpoints and missing tenant context', async () => {
  assert.throws(() => createCustomerMetadataStore({ env: {
    IDENTITY_CUSTOMER_METADATA_API_URL: 'http://metadata.customer.test',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
  }}), /HTTPS/);
  const provider = createCustomerMetadataStore({ env: {
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
  }});
  assert.throws(() => provider.applications.list(), /tenant context/);
});

test('distributed rate limiter sends checks and requires an affirmative health response', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (_url, options) => {
    calls.push(JSON.parse(options.body));
    return response({ allowed: true });
  };
  try {
    const limiter = createAccountSecurityRateLimiter({ env: {
      IDENTITY_DISTRIBUTED_RATE_LIMITER_URL: 'https://limits.customer.test/v1/check',
      IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN: 'y'.repeat(48),
    }});
    assert.equal(await limiter({ key: 'tenant-a:login', limit: 10 }), true);
    assert.equal(await limiter.healthCheck(), true);
    assert.deepEqual(calls, [
      { operation: 'check', input: { key: 'tenant-a:login', limit: 10 }},
      { operation: 'health' },
    ]);
  } finally { globalThis.fetch = originalFetch; }
});


test('HTTP metadata adapter rejects missing or cross-tenant response bindings', async () => {
  const provider = createCustomerMetadataStore({ env: {
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
  }, fetchImpl: async () => response({ ok: true, tenantId: 'tenant-b', result: { id: 'foreign' } }) });
  await assert.rejects(provider.applications.find('application-a', { tenantId: 'tenant-a' }), /invalid envelope/);
  const missingTenant = createCustomerMetadataStore({ env: {
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
  }, fetchImpl: async () => response({ ok: true, result: null }) });
  await assert.rejects(missingTenant.applications.find('application-a', { tenantId: 'tenant-a' }), /invalid envelope/);
});


test('HTTP metadata adapter rejects non-JSON success responses', async () => {
  const provider = createCustomerMetadataStore({ env: {
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'x'.repeat(48),
  }, fetchImpl: async () => new Response('not-json', { status: 200, headers: { 'content-type': 'text/plain' } }) });
  await assert.rejects(provider.applications.find('application-a', { tenantId: 'tenant-a' }), /invalid content type/);
});
