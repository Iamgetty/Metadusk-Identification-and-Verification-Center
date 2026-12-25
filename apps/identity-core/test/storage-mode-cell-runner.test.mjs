import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import {
  DII_STORAGE_MODE_RUNNER_IDS,
  DII_STORAGE_MODE_CELL_RUNNER_VERSION,
  runDiiStorageModeCell,
  evaluateDiiStorageModeCellRuns,
  evaluateDiiInitialLaunchProfileRuns,
} from '../src/storage-mode-cell-runner.mjs';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_REQUIRED_CONFORMANCE_CHECKS,
  DII_STORAGE_MODES,
  DII_STORAGE_MODE_CONFORMANCE_VERSION,
} from '../src/storage-mode-conformance.mjs';
import { DII_PROCESS_RUNNER_ENVELOPE_VERSION } from '../src/storage-mode-process-runners.mjs';

function runnerEnvelope(context, runnerId, report) {
  return {
    runnerContractVersion: DII_PROCESS_RUNNER_ENVELOPE_VERSION,
    runnerId,
    storageMode: context.storageMode,
    identityAuthority: context.identityAuthority,
    cellRunId: context.cellRunId,
    ...report,
  };
}

function successfulRunner(ids, runnerId = 'identity-provider') {
  return async context => runnerEnvelope(context, runnerId, {
    runId: randomUUID(),
    passed: true,
    checks: ids.map(id => ({ id, passed: true })),
  });
}

test('executes configured synthetic runners and binds output to the selected cell', async () => {
  let invocation;
  const run = await runDiiStorageModeCell({
    storageMode: 'customer-owned',
    identityAuthority: 'delegated',
    runners: {
      'identity-provider': async context => {
        invocation = context;
        return successfulRunner([
          'credential-authentication',
          'invalid-credential-rejection',
        ])(context);
      },
    },
    requiredRunnerIds: ['identity-provider'],
  });

  assert.equal(invocation.storageMode, 'customer-owned');
  assert.equal(invocation.identityAuthority, 'delegated');
  assert.equal(run.storageMode, 'customer-owned');
  assert.equal(run.identityAuthority, 'delegated');
  assert.equal(run.runnerContractVersion, DII_STORAGE_MODE_CELL_RUNNER_VERSION);
  assert.equal(run.sourceRuns.length, 1);
  assert.equal(run.sourceRuns[0].runnerId, 'identity-provider');
  assert.equal(run.sourceRuns[0].runnerContractVersion, DII_PROCESS_RUNNER_ENVELOPE_VERSION);
  assert.equal(run.sourceRuns[0].storageMode, 'customer-owned');
  assert.equal(run.sourceRuns[0].identityAuthority, 'delegated');
  assert.equal(run.sourceRuns[0].cellRunId, run.cellRunId);
  assert.equal(run.checks.find(check => check.id === 'identity.authentication').passed, true);
  assert.equal(run.evidenceAuthenticated, false);
  assert.equal(run.productionQualified, false);
  assert.equal(run.status, 'incomplete-or-failed');
});



test('rejects runner reports whose invocation envelope does not match the active cell', async () => {
  const run = await runDiiStorageModeCell({
    storageMode: 'customer-owned',
    identityAuthority: 'delegated',
    runners: {
      'identity-provider': async context => ({
        ...runnerEnvelope(context, 'identity-provider', {
          runId: randomUUID(),
          passed: true,
          checks: [
            { id: 'credential-authentication', passed: true },
            { id: 'invalid-credential-rejection', passed: true },
          ],
        }),
        storageMode: 'standalone',
      }),
    },
    requiredRunnerIds: ['identity-provider'],
  });
  assert.ok(run.errors.includes('runner-report-envelope-invalid:identity-provider'));
  assert.equal(run.sourceRuns.length, 0);
  assert.equal(run.checks.find(check => check.id === 'identity.authentication').passed, false);
  assert.equal(run.evidenceAuthenticated, false);
  assert.equal(run.productionQualified, false);
});

test('missing runner functions are incomplete and never become passing checks', async () => {
  const run = await runDiiStorageModeCell({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    runners: {},
    requiredRunnerIds: ['identity-provider'],
  });
  assert.ok(run.errors.includes('runner-not-configured:identity-provider'));
  assert.equal(run.checks.find(check => check.id === 'identity.authentication').passed, false);
  assert.equal(run.productionQualified, false);
});

test('runner exceptions and malformed or duplicate run IDs fail closed without leaking details', async () => {
  const duplicateId = randomUUID();
  const run = await runDiiStorageModeCell({
    storageMode: 'customer-owned',
    identityAuthority: 'first-party',
    runners: {
      'identity-provider': async () => {
        throw new Error('private provider secret');
      },
      'account-security': async context => runnerEnvelope(context, 'account-security', {
        runId: duplicateId,
        passed: true,
        checks: [],
      }),
      metadata: async context => runnerEnvelope(context, 'metadata', {
        runId: duplicateId,
        passed: true,
        checks: [],
      }),
    },
    requiredRunnerIds: ['identity-provider', 'account-security', 'metadata'],
  });
  assert.ok(run.errors.includes('runner-execution-failed:identity-provider'));
  assert.ok(run.errors.includes('runner-report-invalid:metadata'));
  assert.equal(JSON.stringify(run).includes('private provider secret'), false);
  assert.equal(run.productionQualified, false);
});

test('rejects unsupported cell identities and invalid runner selections', async () => {
  await assert.rejects(() => runDiiStorageModeCell({
    storageMode: 'dii-owned-postgres',
    identityAuthority: 'delegated',
    runners: {},
    requiredRunnerIds: ['identity-provider'],
  }), TypeError);
  await assert.rejects(() => runDiiStorageModeCell({
    storageMode: 'standalone',
    identityAuthority: 'delegated',
    runners: {},
    requiredRunnerIds: ['unknown-runner'],
  }), TypeError);
});

test('eight executed profiles retain all current evidence gaps and cannot qualify parity', async () => {
  const runs = [];
  for (const storageMode of DII_STORAGE_MODES) {
    for (const identityAuthority of DII_IDENTITY_AUTHORITIES) {
      runs.push(await runDiiStorageModeCell({
        storageMode,
        identityAuthority,
        runners: {
          'identity-provider': async context => runnerEnvelope(context, 'identity-provider', {
            runId: randomUUID(),
            passed: true,
            checks: [
              { id: 'credential-authentication', passed: true },
              { id: 'invalid-credential-rejection', passed: true },
            ],
          }),
        },
        requiredRunnerIds: ['identity-provider'],
      }));
    }
  }
  const result = evaluateDiiStorageModeCellRuns(runs);
  assert.equal(result.status, 'not-passed');
  assert.equal(result.parityPassed, false);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
  assert.ok(result.cells[0].failedChecks.includes('identity.registration'));
});

test('serialized or hand-authored complete reports are not accepted as executed cell evidence', () => {
  const handAuthored = DII_STORAGE_MODES.flatMap(storageMode =>
    DII_IDENTITY_AUTHORITIES.map(identityAuthority => ({
      contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
      runnerContractVersion: DII_STORAGE_MODE_CELL_RUNNER_VERSION,
      storageMode,
      identityAuthority,
      status: 'coverage-complete-unverified',
      checks: DII_REQUIRED_CONFORMANCE_CHECKS.map(id => ({ id, passed: true })),
      evidenceAuthenticated: false,
      productionQualified: false,
    })),
  );
  const result = evaluateDiiStorageModeCellRuns(handAuthored);
  assert.equal(result.status, 'not-passed');
  assert.equal(result.parityPassed, false);
  assert.ok(result.errors.includes('eight-authentic-in-process-cell-executions-required'));
});

test('runner inventory remains explicit and stable', () => {
  assert.deepEqual(DII_STORAGE_MODE_RUNNER_IDS, [
    'identity-provider', 'audit-history', 'privacy-export', 'privacy-deletion',
    'account-security', 'metadata', 'rate-limiter', 'signing', 'oidc-provider',
    'webauthn', 'delegated-registration-lifecycle', 'portable-identity',
  ]);
});


test('PostgreSQL OIDC runner is restricted to customer-owned storage profiles', async () => {
  await assert.rejects(() => runDiiStorageModeCell({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    runners: { 'oidc-provider': async () => ({ runId: randomUUID(), passed: true, checks: [] }) },
    requiredRunnerIds: ['oidc-provider'],
  }), TypeError);
  await assert.rejects(() => runDiiStorageModeCell({
    storageMode: 'metadusk-mis',
    identityAuthority: 'delegated',
    runners: { 'oidc-provider': async () => ({ runId: randomUUID(), passed: true, checks: [] }) },
    requiredRunnerIds: ['oidc-provider'],
  }), TypeError);
});

test('positive delegated lifecycle runner is required only for the customer-owned delegated cell', async () => {
  const delegated = await runDiiStorageModeCell({
    storageMode: 'customer-owned',
    identityAuthority: 'delegated',
    runners: {},
  });
  assert.ok(delegated.errors.includes('runner-not-configured:delegated-registration-lifecycle'));

  const firstParty = await runDiiStorageModeCell({
    storageMode: 'customer-owned',
    identityAuthority: 'first-party',
    runners: {},
  });
  assert.equal(firstParty.errors.includes('runner-not-configured:delegated-registration-lifecycle'), false);

  const misDelegated = await runDiiStorageModeCell({
    storageMode: 'metadusk-mis',
    identityAuthority: 'delegated',
    runners: {},
  });
  assert.equal(misDelegated.errors.includes('runner-not-configured:delegated-registration-lifecycle'), false);
});


test('initial launch profile contract explicitly includes all eight arrangements and authorities', () => {
  const result = evaluateDiiInitialLaunchProfileRuns([]);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.equal(result.productionQualified, false);
  assert.equal(result.requiredProfiles.length, 8);
  assert.deepEqual(result.requiredProfiles, DII_STORAGE_MODES.flatMap(storageMode =>
    DII_IDENTITY_AUTHORITIES.map(identityAuthority => ({ storageMode, identityAuthority })),
  ));
  assert.ok(result.profiles.some(profile =>
    profile.storageMode === 'dii-state-authority' && profile.identityAuthority === 'first-party'));
  assert.ok(result.profiles.some(profile =>
    profile.storageMode === 'standalone' && profile.identityAuthority === 'first-party' &&
    profile.status === 'missing'));
});
