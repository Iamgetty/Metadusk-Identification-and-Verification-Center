import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createDiiProcessBackedRunners } from '../src/storage-mode-process-runners.mjs';

test('portable identity profile receives only its explicitly allowlisted synthetic configuration', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-portable-runner-'));
  const previousAuthorization = process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES;
  const previousUnrelated = process.env.DII_UNRELATED_PRODUCTION_SECRET;
  try {
    await mkdir(join(cwd, 'scripts'));
    const observedKeys = [
      'IDENTITY_PORTABLE_CONFORMANCE_FIXTURES_MODULE',
      'IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL',
      'IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN',
      'IDENTITY_PORTABLE_AUDIT_WITNESS_URL',
      'IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN',
      'IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON',
      'IDENTITY_PORTABLE_CREDENTIAL_ISSUER',
      'IDENTITY_PORTABLE_CREDENTIAL_AUDIENCE',
      'IDENTITY_PORTABLE_CREDENTIAL_ORIGIN',
      'IDENTITY_PORTABLE_CREDENTIAL_RP_ID',
    ];
    const child = [
      'const keys = ' + JSON.stringify(observedKeys) + ';',
      'const values = Object.fromEntries(keys.map(key => [key, process.env[key] ?? null]));',
      'process.stdout.write(JSON.stringify({',
      'runId: ' + JSON.stringify(randomUUID()) + ',',
      'passed: true,',
      'checks: [],',
      'values,',
      'writeAuthorization: process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES ?? null,',
      'unrelatedSecret: process.env.DII_UNRELATED_PRODUCTION_SECRET ?? null,',
      '}));',
    ].join('\n');
    await writeFile(join(cwd, 'scripts', 'run-portable-identity-authority-conformance.mjs'), child);
    process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = 'true';
    process.env.DII_UNRELATED_PRODUCTION_SECRET = 'must-not-cross-process-boundary';

    const expected = Object.fromEntries(observedKeys.map(key => [key, 'synthetic-' + key.toLowerCase()]));
    const runners = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'dii-state-authority.first-party': {
          NODE_ENV: 'test',
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-portable-profile',
          ...expected,
        },
      },
    });
    const report = await runners['portable-identity']({
      storageMode: 'dii-state-authority',
      identityAuthority: 'first-party',
      cellRunId: randomUUID(),
    });

    assert.deepEqual(report.values, expected);
    assert.equal(report.writeAuthorization, 'true');
    assert.equal(report.unrelatedSecret, null);
  } finally {
    if (previousAuthorization === undefined) delete process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES;
    else process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = previousAuthorization;
    if (previousUnrelated === undefined) delete process.env.DII_UNRELATED_PRODUCTION_SECRET;
    else process.env.DII_UNRELATED_PRODUCTION_SECRET = previousUnrelated;
    await rm(cwd, { recursive: true, force: true });
  }
});
