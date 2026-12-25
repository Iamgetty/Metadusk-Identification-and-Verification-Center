import test from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createDiiProcessBackedRunners, DII_PROCESS_RUNNER_ENVELOPE_VERSION } from '../src/storage-mode-process-runners.mjs';

test('delegated lifecycle CLI package command points to the existing conformance entrypoint', async () => {
  const packageJson = JSON.parse(await (await import('node:fs/promises')).readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(
    packageJson.scripts['conformance:identity-registration-lifecycle'],
    'node conformance/run-customer-identity-registration-lifecycle-conformance.mjs',
  );
  await access(new URL('../conformance/run-customer-identity-registration-lifecycle-conformance.mjs', import.meta.url), fsConstants.R_OK);
});

test('process-backed delegated lifecycle runner launches the conformance directory entrypoint', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-lifecycle-runner-'));
  const previousExecution = process.env.DII_CONFORMANCE_EXECUTION_APPROVED;
  const previousWrites = process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES;
  try {
    await mkdir(join(cwd, 'scripts'));
    await mkdir(join(cwd, 'conformance'));
    const report = {
      runId: randomUUID(),
      passed: true,
      checks: Array.from({ length: 11 }, (_, i) => ({ id: 'check-' + i, passed: true })),
    };
    await writeFile(
      join(cwd, 'conformance', 'run-customer-identity-registration-lifecycle-conformance.mjs'),
      'process.stdout.write(' + JSON.stringify(JSON.stringify(report) + "\\n") + ');',
    );
    process.env.DII_CONFORMANCE_EXECUTION_APPROVED = 'true';
    process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = 'true';
    const runners = createDiiProcessBackedRunners({
      cwd,
      timeoutMs: 5000,
      cellEnvironment: {
        'customer-owned.delegated': {
          NODE_ENV: 'test',
          IDENTITY_CONFORMANCE_TENANT_ID: 'mdi-conformance-customer',
          IDENTITY_DELEGATED_CONFORMANCE_HARNESS_MODULE: '/tmp/trusted-harness.mjs',
          IDENTITY_DELEGATED_CONFORMANCE_HARNESS_CONFIG_FILE: '/tmp/harness-config.json',
        },
      },
    });
    const cellRunId = randomUUID();
    const actual = await runners['delegated-registration-lifecycle']({
      storageMode: 'customer-owned',
      identityAuthority: 'delegated',
      cellRunId,
    });
    assert.deepEqual(actual, {
      runnerContractVersion: DII_PROCESS_RUNNER_ENVELOPE_VERSION,
      runnerId: 'delegated-registration-lifecycle',
      storageMode: 'customer-owned',
      identityAuthority: 'delegated',
      cellRunId,
      runId: report.runId,
      passed: true,
      checks: report.checks,
    });
  } finally {
    if (previousExecution === undefined) delete process.env.DII_CONFORMANCE_EXECUTION_APPROVED;
    else process.env.DII_CONFORMANCE_EXECUTION_APPROVED = previousExecution;
    if (previousWrites === undefined) delete process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES;
    else process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = previousWrites;
    await rm(cwd, { recursive: true, force: true });
  }
});
