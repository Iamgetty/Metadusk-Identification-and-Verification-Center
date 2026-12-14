import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createDiiProcessBackedRunners } from '../src/storage-mode-process-runners.mjs';

test('process-backed runner executes a real isolated CLI and parses its report', async () => {
  const cwd = await mkdtemp(join(tmpdir(), 'dii-process-runner-'));
  try {
    await mkdir(join(cwd, 'scripts'));
    const report = {
      runId: randomUUID(),
      passed: true,
      checks: [{ id: 'credential-authentication', passed: true }],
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
    const actual = await runners['identity-provider']({
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      cellRunId: randomUUID(),
    });
    assert.deepEqual(actual, report);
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
