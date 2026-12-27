import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDiiMasRegistrationRuntimeProvider } from '../src/dii-mas-state-authority-runtime-provider.mjs';

async function trustModule() {
  const directory = await mkdtemp(join(tmpdir(), 'dii-mas-trust-'));
  await chmod(directory, 0o700);
  const path = join(directory, 'trust.mjs');
  await writeFile(path, `
    export async function createDiiMasRegistrationTrustProvider() {
      return {
        tlsOptions: { key: 'test-key', cert: 'test-cert', ca: 'test-ca' },
        expectedAuthority: 'dii.internal.example',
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

const runtimeEnv = trustPath => ({
  IDENTITY_MAS_STATE_AUTHORITY_URL: 'https://authority.example',
  IDENTITY_MAS_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
  IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'metadusk.dii.first-party',
  IDENTITY_MAS_REGISTRATION_TRUST_MODULE: trustPath,
});

const readyIdentityState = {
  status: 'ready',
  contractVersion: '0.1.0',
  guarantees: {},
  blockers: [],
};

test('built-in runtime composes the existing authority repository and keeps degraded authority unready', async () => {
  const trust = await trustModule();
  try {
    const provider = await createDiiMasRegistrationRuntimeProvider({
      env: runtimeEnv(trust.path),
      fetchImpl: async () => Response.json({ ok: true, result: { status: 'degraded', blockers: ['qualification-pending'] } }),
    });
    assert.equal(provider.expectedAuthority, 'dii.internal.example');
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
  await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({ env: {} }), /IDENTITY_MAS_STATE_AUTHORITY_URL/);
  await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({
    env: {
      IDENTITY_MAS_STATE_AUTHORITY_URL: 'https://authority.example',
      IDENTITY_MAS_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
      IDENTITY_DII_STATE_AUTHORITY_TENANT_ID: 'metadusk.dii.first-party',
      IDENTITY_MAS_REGISTRATION_TRUST_MODULE: 'relative/trust.mjs',
    },
  }), /absolute trusted module path/);
  await assert.rejects(() => createDiiMasRegistrationRuntimeProvider({
    env: {
      IDENTITY_MAS_STATE_AUTHORITY_URL: 'https://authority.example',
      IDENTITY_MAS_STATE_AUTHORITY_TOKEN: 't'.repeat(48),
      IDENTITY_MAS_REGISTRATION_TRUST_MODULE: '/tmp/trust.mjs',
    },
  }), /IDENTITY_DII_STATE_AUTHORITY_TENANT_ID/);
});

test('first-party readiness requires the dedicated DII identity-state authority to be ready', async () => {
  const trust = await trustModule();
  const calls = [];
  try {
    const provider = await createDiiMasRegistrationRuntimeProvider({
      env: runtimeEnv(trust.path),
      fetchImpl: async (url) => {
        const target = String(url);
        calls.push(target);
        if (target.includes('/portable-identity/')) {
          return Response.json({ ok: true, result: {
            status: 'ready', blockers: [],
          } });
        }
        return Response.json({ ok: true, result: {
          ...readyIdentityState,
          status: 'degraded',
          blockers: ['dii-identity-state-runtime-conformance-pending'],
        } });
      },
    });
    assert.equal(await provider.healthCheck(), false);
    assert.ok(calls.some(url => url.endsWith('/v1/dii/identity-state/healthCheckDiiIdentityState')));
  } finally {
    await rm(trust.directory, { recursive: true, force: true });
  }
});

test('first-party readiness passes the identity-state gate only when both authorities are ready', async () => {
  const trust = await trustModule();
  try {
    const provider = await createDiiMasRegistrationRuntimeProvider({
      env: runtimeEnv(trust.path),
      fetchImpl: async (url) => Response.json({ ok: true, result: String(url).includes('/portable-identity/')
        ? { status: 'ready', blockers: [] }
        : readyIdentityState }),
    });
    assert.equal(await provider.healthCheck(), true);
  } finally {
    await rm(trust.directory, { recursive: true, force: true });
  }
});
