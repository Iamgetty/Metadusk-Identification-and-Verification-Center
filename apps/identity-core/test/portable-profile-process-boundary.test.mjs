import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createDiiProcessBackedRunners, DII_PROCESS_RUNNER_ENVELOPE_VERSION } from '../src/storage-mode-process-runners.mjs';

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
      'const checks = keys.map(key => ({ id: "allowlisted-env:" + key, passed: values[key] === "synthetic-" + key.toLowerCase() }));',
      'checks.push({ id: "write-authorization", passed: process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES === "true" });',
      'checks.push({ id: "unrelated-secret-excluded", passed: process.env.DII_UNRELATED_PRODUCTION_SECRET == null });',
      'process.stdout.write(JSON.stringify({',
      'runId: ' + JSON.stringify(randomUUID()) + ',',
      'passed: checks.every(check => check.passed),',
      'checks,',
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
    const cellRunId = randomUUID();
    const report = await runners['portable-identity']({
      storageMode: 'dii-state-authority',
      identityAuthority: 'first-party',
      cellRunId,
    });

    assert.equal(report.runnerContractVersion, DII_PROCESS_RUNNER_ENVELOPE_VERSION);
    assert.equal(report.runnerId, 'portable-identity');
    assert.equal(report.storageMode, 'dii-state-authority');
    assert.equal(report.identityAuthority, 'first-party');
    assert.equal(report.cellRunId, cellRunId);
    assert.equal(report.passed, true);
    assert.equal(report.checks.length, observedKeys.length + 2);
    assert.ok(report.checks.every(check => check.passed === true));
    assert.deepEqual(report.checks.map(check => check.id), [
      ...observedKeys.map(key => 'allowlisted-env:' + key),
      'write-authorization',
      'unrelated-secret-excluded',
    ]);
  } finally {
    if (previousAuthorization === undefined) delete process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES;
    else process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = previousAuthorization;
    if (previousUnrelated === undefined) delete process.env.DII_UNRELATED_PRODUCTION_SECRET;
    else process.env.DII_UNRELATED_PRODUCTION_SECRET = previousUnrelated;
    await rm(cwd, { recursive: true, force: true });
  }
});
