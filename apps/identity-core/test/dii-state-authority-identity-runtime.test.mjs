import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiStateAuthorityIdentityRuntime } from '../src/dii-state-authority-identity-runtime.mjs';

const env = {
  IDENTITY_DII_STATE_AUTHORITY_URL: 'https://dii-edge.example',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN: 'state-authority-token-' + 'x'.repeat(32),
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'metadusk-first-party',
};

test('identity runtime requires the dedicated endpoint, service token and tenant', () => {
  for (const key of Object.keys(env)) {
    const missing = { ...env };
    delete missing[key];
    assert.throws(() => createDiiStateAuthorityIdentityRuntime({ env: missing }), new RegExp(key));
  }
});

test('identity runtime composes only the State Authority repository and fails health closed', async () => {
  let requestUrl;
  const runtime = createDiiStateAuthorityIdentityRuntime({
    env,
    fetchImpl: async url => {
      requestUrl = String(url);
      return Response.json({
        ok: true,
        result: {
          status: 'degraded',
          contractVersion: '0.1.0',
          guarantees: { durableState: true, strictTenantIsolation: true },
          blockers: ['runtime-not-qualified'],
        },
      });
    },
  });
  assert.equal(typeof runtime.identityRepository.findById, 'function');
  assert.equal(typeof runtime.identityRepository.updateProfile, 'function');
  assert.equal(await runtime.healthCheck(), false);
  assert.match(requestUrl, /dii-edge\.example\/internal\/dii-state-authority\/v1\/dii\/identity-state\/healthCheckDiiIdentityState$/);
  assert.equal('fallback' in runtime, false);
});

test('identity runtime rejects insecure State Authority endpoints', () => {
  assert.throws(() => createDiiStateAuthorityIdentityRuntime({
    env: { ...env, IDENTITY_DII_STATE_AUTHORITY_URL: 'http://dii-edge.example' },
  }), /HTTPS origin/);
});
