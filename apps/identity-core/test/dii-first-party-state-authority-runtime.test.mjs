import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiFirstPartyStateAuthorityRuntime } from '../src/dii-first-party-state-authority-runtime.mjs';

const env = {
  IDENTITY_DII_STATE_AUTHORITY_URL: 'https://dii-edge.example',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN: 'state-authority-token-' + 'x'.repeat(32),
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'metadusk-first-party',
};

test('unified runtime requires the dedicated endpoint, token and tenant', () => {
  for (const key of Object.keys(env)) {
    const missing = { ...env };
    delete missing[key];
    assert.throws(() => createDiiFirstPartyStateAuthorityRuntime({ env: missing }), new RegExp(key));
  }
});

test('identity and organisation providers share one dedicated tenant-scoped authority client', async () => {
  const requests = [];
  const runtime = createDiiFirstPartyStateAuthorityRuntime({
    env,
    fetchImpl: async url => {
      requests.push(String(url));
      return Response.json({
        ok: true,
        result: {
          status: 'ready',
          contractVersion: '0.1.0',
          guarantees: { durableState: true, strictTenantIsolation: true },
          blockers: [],
        },
      });
    },
  });
  assert.equal(runtime.identityRepository.authority, runtime.authority);
  assert.equal(runtime.organisationRegistry.authority, runtime.authority);\n  assert.equal(runtime.applicationRegistry.authority, runtime.authority);
  assert.equal(runtime.identityRepository.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.organisationRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);\n  assert.equal(runtime.applicationRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(await runtime.healthCheck(), true);
  assert.equal(requests.length, 3);
  assert.ok(requests.every(url => url.startsWith('https://dii-edge.example/internal/dii-state-authority/')));
  assert.ok(requests.every(url => url.endsWith('/healthCheckDiiIdentityState')));
});

test('unified runtime fails health when either State Authority health result is degraded', async () => {
  let count = 0;
  const runtime = createDiiFirstPartyStateAuthorityRuntime({
    env,
    fetchImpl: async () => {
      count += 1;
      return Response.json({
        ok: true,
        result: {
          status: count === 1 ? 'ready' : 'degraded',
          contractVersion: '0.1.0',
          guarantees: { durableState: true, strictTenantIsolation: true },
          blockers: count === 1 ? [] : ['audit-witness-pending'],
        },
      });
    },
  });
  assert.equal(await runtime.healthCheck(), false);
});

test('unified runtime rejects non-HTTPS endpoints and invalid timeouts', () => {
  assert.throws(() => createDiiFirstPartyStateAuthorityRuntime({
    env: { ...env, IDENTITY_DII_STATE_AUTHORITY_URL: 'http://dii-edge.example' },
  }), /HTTPS origin/);
  assert.throws(() => createDiiFirstPartyStateAuthorityRuntime({
    env: { ...env, IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS: 'not-a-number' },
  }), /configuration is invalid/);
});
