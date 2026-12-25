import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createDiiProcessBackedRunners, DII_PROCESS_RUNNER_ENVELOPE_VERSION } from '../src/storage-mode-process-runners.mjs';

test('process-backed runner executes a real isolated CLI and parses its report', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-process-runner-'));
  try {
    await mkdir(join(cwd, 'scripts'));
    const report = {
      runId: randomUUID(),
      passed: true,
      tenantId: 'must-not-cross-runner-boundary',
      secret: 'must-not-cross-runner-boundary',
      checks: [{
        id: 'credential-authentication',
        passed: true,
        detail: 'must-not-cross-runner-boundary',
      }],
    };
    await writeFile(join(cwd, 'scripts', 'run-customer-identity-provider-conformance.mjs'),
      'process.stdout.write(JSON.stringify(' + JSON.stringify(report) + ') + "\\n");\n');
    const runners = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'standalone.first-party': {
          NODE_ENV: 'test',
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-standalone',
        },
      },
    });
    const cellRunId = randomUUID();
    const actual = await runners['identity-provider']({
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      cellRunId,
    });
    assert.deepEqual(actual, {
      runnerContractVersion: DII_PROCESS_RUNNER_ENVELOPE_VERSION,
      runnerId: 'identity-provider',
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      cellRunId,
      runId: report.runId,
      passed: true,
      checks: [{ id: 'credential-authentication', passed: true }],
    });
    assert.equal(JSON.stringify(actual).includes('must-not-cross-runner-boundary'), false);
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
});

test('process-backed runners reject missing synthetic tenant and do not enable write authorization', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-process-runner-'));
  try {
    await mkdir(join(cwd, 'scripts'));
    await writeFile(join(cwd, 'scripts', 'run-customer-identity-provider-conformance.mjs'),
      'process.stdout.write(JSON.stringify({runId:"' + randomUUID() + '",passed:true,checks:[]}));');
    const runners = createDiiProcessBackedRunners({
      cwd,
      cellEnvironment: { 'standalone.first-party': { NODE_ENV: 'test' } },
    });
    await assert.rejects(() => runners['identity-provider']({
      storageMode: 'standalone', identityAuthority: 'first-party', cellRunId: randomUUID(),
    }), /reserved synthetic conformance tenant/);
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
});

test('child runners do not inherit unrelated parent secrets and reject inherited production mode', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-process-runner-'));
  const previousNodeEnv = process.env.NODE_ENV;
  const previousUnrelatedSecret = process.env.DII_UNRELATED_PRODUCTION_SECRET;
  try {
    await mkdir(join(cwd, 'scripts'));
    const report = { runId: randomUUID(), passed: true, checks: [] };
    const childSource = 'process.stdout.write(JSON.stringify({ ...' + JSON.stringify(report) +
      ', leakedSecret: process.env.DII_UNRELATED_PRODUCTION_SECRET ?? null }) + ' + JSON.stringify('\\n') + ');';
    await writeFile(join(cwd, 'scripts', 'run-customer-identity-provider-conformance.mjs'), childSource);
    process.env.NODE_ENV = 'test';
    process.env.DII_UNRELATED_PRODUCTION_SECRET = 'must-not-cross-process-boundary';
    const runners = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'standalone.first-party': {
          NODE_ENV: 'test',
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-isolation',
        },
      },
    });
    const cellRunId = randomUUID();
    const actual = await runners['identity-provider']({
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      cellRunId,
    });
    assert.equal(actual.leakedSecret, undefined);
    assert.equal(actual.cellRunId, cellRunId);
    assert.equal(actual.runnerId, 'identity-provider');

    process.env.NODE_ENV = 'production';
    const inheritedProduction = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'standalone.first-party': {
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-production',
        },
      },
    });
    await assert.rejects(() => inheritedProduction['identity-provider']({
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      cellRunId: randomUUID(),
    }), /not staging or test/);
  } finally {
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
    if (previousUnrelatedSecret === undefined) delete process.env.DII_UNRELATED_PRODUCTION_SECRET;
    else process.env.DII_UNRELATED_PRODUCTION_SECRET = previousUnrelatedSecret;
    await rm(cwd, { recursive: true, force: true });
  }
});

test('process-backed launch runners expose only implemented provider runners', () => {
  const runners = createDiiProcessBackedRunners({ cellEnvironment: {} });
  assert.deepEqual(Object.keys(runners).sort(), [
    'account-security',
    'audit-history',
    'delegated-registration-lifecycle',
    'identity-provider',
    'metadata',
    'oidc-provider',
    'portable-identity',
    'privacy-deletion',
    'privacy-export',
    'rate-limiter',
    'signing',
    'webauthn',
  ]);
});

test('OIDC profile runner launches the non-interactive PostgreSQL conformance CLI with an explicit synthetic configuration', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-oidc-process-runner-'));
  try {
    await mkdir(join(cwd, 'scripts'));
    const report = {
      runId: randomUUID(),
      runnerContractVersion: '1.0.0',
      passed: true,
      checks: ['authorization-code', 'pkce-s256', 'state-single-use', 'nonce',
        'id-token-signature', 'userinfo-subject', 'durable-session', 'session-revocation']
        .map(id => ({ id, passed: true })),
    };
    await writeFile(join(cwd, 'scripts', 'run-oidc-postgres-synthetic-conformance.mjs'),
      'process.stdout.write(JSON.stringify(' + JSON.stringify(report) + ') + "\\n");\n');
    const runners = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'customer-owned.first-party': {
          NODE_ENV: 'test',
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-oidc',
          IDENTITY_CUSTOMER_TENANT_ID: 'mdi-conformance-oidc',
          IDENTITY_OIDC_ISSUER: 'https://issuer.synthetic.invalid',
          IDENTITY_OIDC_CLIENT_ID: 'dii-synthetic-client',
          IDENTITY_OIDC_CLIENT_SECRET: 'synthetic-only-secret',
          IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: 'A'.repeat(43),
          IDENTITY_OIDC_CONFORMANCE_APPROVED: 'true',
          IDENTITY_OIDC_REDIRECT_URI: 'https://dii.synthetic.invalid/callback',
          IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT: 'synthetic-subject',
        },
      },
    });
    const cellRunId = randomUUID();
    const actual = await runners['oidc-provider']({
      storageMode: 'customer-owned',
      identityAuthority: 'first-party',
      cellRunId,
    });
    assert.deepEqual(actual, {
      runnerContractVersion: DII_PROCESS_RUNNER_ENVELOPE_VERSION,
      runnerId: 'oidc-provider',
      storageMode: 'customer-owned',
      identityAuthority: 'first-party',
      cellRunId,
      ...report,
    });
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
});


test('process-backed runners enforce profile applicability even when invoked directly', async () => {
  const runners = createDiiProcessBackedRunners({
    cellEnvironment: {
      'standalone.first-party': {
        NODE_ENV: 'test',
        IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-direct-guard',
      },
      'customer-owned.first-party': {
        NODE_ENV: 'test',
        IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-direct-guard',
      },
    },
  });
  await assert.rejects(() => runners['oidc-provider']({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    cellRunId: randomUUID(),
  }), /not supported for the selected DII profile/);
  await assert.rejects(() => runners['delegated-registration-lifecycle']({
    storageMode: 'customer-owned',
    identityAuthority: 'first-party',
    cellRunId: randomUUID(),
  }), /not supported for the selected DII profile/);
  await assert.rejects(() => runners['portable-identity']({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    cellRunId: randomUUID(),
  }), /not supported for the selected DII profile/);
});


test('process-backed runners reject invalid profile and run identifiers before launch', async () => {
  const runners = createDiiProcessBackedRunners({ cellEnvironment: {} });
  const validRunId = randomUUID();

  await assert.rejects(() => runners['identity-provider']({
    storageMode: 'unknown-mode',
    identityAuthority: 'first-party',
    cellRunId: validRunId,
  }), /supported DII profile and valid cell run ID/);

  await assert.rejects(() => runners['identity-provider']({
    storageMode: 'standalone',
    identityAuthority: 'unknown-authority',
    cellRunId: validRunId,
  }), /supported DII profile and valid cell run ID/);

  await assert.rejects(() => runners['identity-provider']({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    cellRunId: 'not-a-uuid',
  }), /supported DII profile and valid cell run ID/);
});
