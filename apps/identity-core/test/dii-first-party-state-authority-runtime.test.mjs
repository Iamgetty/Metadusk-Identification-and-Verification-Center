import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDiiFirstPartyStateAuthorityRuntime } from '../src/dii-first-party-state-authority-runtime.mjs';

const env = {
  IDENTITY_DII_STATE_AUTHORITY_URL: 'https://dii-edge.example',
  IDENTITY_DII_STATE_AUTHORITY_TOKEN: 'state-authority-token-' + 'x'.repeat(32),
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'metadusk-first-party',
  IDENTITY_MAS_AUTHORITY_ID: 'metadusk-production-authority',
};

test('unified runtime requires the dedicated endpoint, token and tenant', () => {
  for (const key of Object.keys(env)) {
    const missing = { ...env };
    delete missing[key];
    assert.throws(() => createDiiFirstPartyStateAuthorityRuntime({ env: missing }), new RegExp(key));
  }
});

test('first-party DII providers share one dedicated tenant-scoped authority client', async () => {
  const requests = [];
  const runtime = createDiiFirstPartyStateAuthorityRuntime({
    env,
    fetchImpl: async url => {
      requests.push(String(url));
      return Response.json({
        ok: true,
        result: {
          status: 'ready',
          contractVersion: '0.4.0',
          guarantees: { durableState: true, strictTenantIsolation: true },
          blockers: [],
        },
      });
    },
  });
  assert.equal(runtime.identityRepository.authority, runtime.authority);
  assert.equal(runtime.organisationRegistry.authority, runtime.authority);
  assert.equal(runtime.applicationRegistry.authority, runtime.authority);
  assert.equal(runtime.serviceIdentityRegistry.authority, runtime.authority);
  assert.equal(runtime.authorizationPolicyRegistry.authority, runtime.authority);
  assert.equal(runtime.subjectReferenceRegistry.authority, runtime.authority);
  assert.equal(runtime.identityRepository.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.organisationRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.applicationRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.serviceIdentityRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.authorizationPolicyRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.subjectReferenceRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  assert.equal(runtime.clientResourceContextRegistry.authorityId, env.IDENTITY_MAS_AUTHORITY_ID);
  assert.equal(runtime.requestReplayRegistry.tenantId, env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID);
  const tenantA = runtime.forTenant('tenant-a');
  const tenantB = runtime.forTenant('tenant-b');
  assert.equal(tenantA.tenantId, 'tenant-a');
  assert.equal(tenantB.tenantId, 'tenant-b');
  assert.equal(tenantA.subjectReferenceRegistry.authority, runtime.authority);
  assert.equal(tenantA.subjectReferenceRegistry.tenantId, 'tenant-a');
  assert.equal(tenantB.subjectReferenceRegistry.tenantId, 'tenant-b');
  assert.notEqual(tenantA.subjectReferenceRegistry, tenantB.subjectReferenceRegistry);
  assert.equal(tenantA.clientResourceContextRegistry.authorityId, env.IDENTITY_MAS_AUTHORITY_ID);
  assert.throws(() => runtime.forTenant('../tenant-a'), /canonical DII State Authority tenant ID/);
  assert.equal(await runtime.healthCheck(), true);
  assert.equal(requests.length, 8);
  assert.ok(requests.every(url => url.startsWith('https://dii-edge.example/internal/dii-state-authority/')));
  assert.ok(requests.every(url => url.endsWith('/healthCheckDiiIdentityState')));
});

test('unified runtime fails health when any State Authority health result is degraded', async () => {
  let count = 0;
  const runtime = createDiiFirstPartyStateAuthorityRuntime({
    env,
    fetchImpl: async () => {
      count += 1;
      return Response.json({
        ok: true,
        result: {
          status: count === 1 ? 'ready' : 'degraded',
          contractVersion: '0.4.0',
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

test('production unified runtime reads the State Authority token from an owner-only file', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-runtime-token-'));
  await chmod(directory, 0o700);
  const tokenFile = join(directory, 'state-authority-token');
  const token = 'production-state-authority-token-' + 'x'.repeat(32);
  try {
    await writeFile(tokenFile, token, { mode: 0o400 });
    await chmod(tokenFile, 0o400);
    const productionEnv = {
      ...env,
      NODE_ENV: 'production',
      IDENTITY_DII_STATE_AUTHORITY_URL: 'https://metadusk-dii-edge.metadusk.workers.dev',
      IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE: tokenFile,
    };
    delete productionEnv.IDENTITY_DII_STATE_AUTHORITY_TOKEN;
    const runtime = createDiiFirstPartyStateAuthorityRuntime({
      env: productionEnv,
      fetchImpl: async (_url, init) => {
        assert.equal(init.headers.authorization, 'Bearer ' + token);
        return Response.json({
          ok: true,
          result: {
            status: 'ready', contractVersion: '0.4.0',
            guarantees: { durableState: true, strictTenantIsolation: true }, blockers: [],
          },
        });
      },
    });
    assert.equal(await runtime.healthCheck(), true);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
