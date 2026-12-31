import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createDiiMasRegistrationRuntimeProvider } from '../src/dii-mas-state-authority-runtime-provider.mjs';

async function trustModule({ includeFreshness = true } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'dii-mas-trust-'));
  await chmod(directory, 0o700);
  const path = join(directory, 'trust.mjs');
  await writeFile(path, `
    export async function createDiiMasRegistrationTrustProvider() {
      return {
        tlsOptions: { key: 'test-key', cert: 'test-cert', ca: 'test-ca' },
        expectedAuthority: 'dii.internal.example',
        ${includeFreshness ? "freshness: { maxAgeSeconds: 45, maxFutureSkewSeconds: 3 }," : ""}
        resolvePeerCertificate: async () => ({ serviceId: 'mas' }),
        resolveMasPublicKey: async () => ({ keyId: 'mas-key' }),
        authorizeOperation: async () => true,
        diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-key', privateKey: { asymmetricKeyType: 'ed25519' } }),
        healthCheck: async () => true,
      };
    }
  `);
  await chmod(path, 0o600);
  return { directory, path };
}

test('built-in runtime composes the existing authority repository and keeps degraded authority unready', async () => {
  const trust = await trustModule();
  try {
    const provider = await createDiiMasRegistrationRuntimeProvider({
      env: {
        IDENTITY_DII_STATE_AUTHORITY_URL: 'https://authority.example',
        IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'tenant-provider-test',
        IDENTITY_DII_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
        IDENTITY_MAS_REGISTRATION_TRUST_MODULE: trust.path,
      },
      fetchImpl: async () => Response.json({ ok: true, result: { status: 'degraded', blockers: ['qualification-pending'] } }),
    });
    assert.equal(provider.expectedAuthority, 'dii.internal.example');
    assert.deepEqual(provider.freshness, { maxAgeSeconds: 45, maxFutureSkewSeconds: 3 });
    assert.equal(typeof provider.registrationService.registerIdentity, 'function');
    assert.equal(typeof provider.registrationService.consumeServiceNonce, 'function');
    assert.equal(typeof provider.subjectResolutionService.resolveSubject, 'function');
    assert.equal(typeof provider.authorizeOperation, 'function');
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await rm(trust.directory, { recursive: true, force: true });
  }
});

test('built-in runtime rejects missing authority configuration and untrusted trust paths', async () => {
  await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({ env: {} }), /IDENTITY_DII_STATE_AUTHORITY_URL/);
  await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({
    env: {
      IDENTITY_DII_STATE_AUTHORITY_URL: 'https://authority.example',
        IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'tenant-provider-test',
      IDENTITY_DII_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
      IDENTITY_MAS_REGISTRATION_TRUST_MODULE: 'relative/trust.mjs',
    },
  }), /absolute trusted module path/);
});


test('built-in runtime exposes DII identity-state operations separately from MAS registration and fails closed on authority degradation', async () => {
  const trust = await trustModule();
  const calls = [];
  try {
    const provider = await createDiiMasRegistrationRuntimeProvider({
      env: {
        IDENTITY_DII_STATE_AUTHORITY_URL: 'https://authority.example',
        IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'tenant-provider-test',
        IDENTITY_DII_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
        IDENTITY_MAS_REGISTRATION_TRUST_MODULE: trust.path,
      },
      fetchImpl: async (url, init) => {
        calls.push({ url: String(url), init });
        if (String(url).includes('/portable-identity/')) {
          return Response.json({ ok: true, result: { status: 'degraded', blockers: ['qualification-pending'] } });
        }
        return Response.json({ ok: true, result: {
          status: 'degraded', contractVersion: '0.1.0', guarantees: {},
          blockers: ['identity-state-conformance-pending'],
        } });
      },
    });
    assert.equal(typeof provider.registrationService.registerIdentity, 'function');
    assert.equal(typeof provider.identityStateAuthority.createOrRecoverIdentity, 'function');
    assert.equal(typeof provider.identityStateAuthority.transitionIdentityStatus, 'function');
    assert.equal(typeof provider.identityStateAuthority.deleteIdentity, 'function');
    assert.equal(provider.identityStateAuthority.guarantees.restartRecovery, false);
    const health = await provider.identityStateAuthority.healthCheck('tenant-provider-test');
    assert.equal(health.status, 'degraded');
    assert.ok(calls.at(-1).url.endsWith('/v1/dii/identity-state/healthCheckDiiIdentityState'));
    assert.equal(calls.at(-1).init.headers.authorization, 'Bearer ' + 't'.repeat(48));
    // Existing provider readiness remains fail-closed; this adapter does not
    // silently qualify the separate identity-state runtime.
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await rm(trust.directory, { recursive: true, force: true });
  }
});


test('built-in runtime refuses an operator trust provider without an explicit freshness policy', async () => {
  const trust = await trustModule({ includeFreshness: false });
  try {
    await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({
      env: {
        IDENTITY_DII_STATE_AUTHORITY_URL: 'https://authority.example',
        IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'tenant-provider-test',
        IDENTITY_DII_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
        IDENTITY_MAS_REGISTRATION_TRUST_MODULE: trust.path,
      },
    }), /TLS or signing authorities/);
  } finally {
    await rm(trust.directory, { recursive: true, force: true });
  }
});
