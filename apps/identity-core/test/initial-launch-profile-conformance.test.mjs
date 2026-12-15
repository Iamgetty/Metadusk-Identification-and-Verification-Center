import test from 'node:test';
import assert from 'node:assert/strict';
import {
  runDiiStorageModeCell,
  evaluateDiiInitialLaunchProfileRuns,
} from '../src/storage-mode-cell-runner.mjs';

test('initial launch gate evaluates the two approved profiles without requiring MIS', async () => {
  const runs = [];
  for (const profile of [
    { storageMode: 'standalone', identityAuthority: 'first-party' },
    { storageMode: 'customer-owned', identityAuthority: 'delegated' },
  ]) {
    runs.push(await runDiiStorageModeCell({
      ...profile,
      runners: {},
      requiredRunnerIds: ['identity-provider'],
    }));
  }

  const result = evaluateDiiInitialLaunchProfileRuns(runs);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
  assert.equal(result.allModesParityQualified, false);
  assert.equal(result.profiles.length, 2);
  assert.ok(result.errors.some(error => error.startsWith('launch-profile-coverage-incomplete:')));
  assert.equal(result.errors.some(error => error.includes('metadusk-mis')), false);
  assert.equal(result.errors.some(error => error.startsWith('missing-launch-profile:')), false);
});

test('initial launch gate requires both exact authority/storage profiles', () => {
  const result = evaluateDiiInitialLaunchProfileRuns([]);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.ok(result.errors.includes('missing-launch-profile:standalone:first-party'));
  assert.ok(result.errors.includes('missing-launch-profile:customer-owned:delegated'));
  assert.equal(result.errors.some(error => error.includes('metadusk-mis')), false);
});

test('initial launch gate rejects hand-authored or serialized cell reports', () => {
  const result = evaluateDiiInitialLaunchProfileRuns([
    {
      storageMode: 'standalone',
      identityAuthority: 'first-party',
      runnerContractVersion: '1.0.0',
      status: 'coverage-complete-unverified',
      checks: Array.from({ length: 18 }, (_, index) => ({ id: 'check-' + index, passed: true })),
      evidenceAuthenticated: false,
      productionQualified: false,
    },
    {
      storageMode: 'customer-owned',
      identityAuthority: 'delegated',
      runnerContractVersion: '1.0.0',
      status: 'coverage-complete-unverified',
      checks: Array.from({ length: 18 }, (_, index) => ({ id: 'check-' + index, passed: true })),
      evidenceAuthenticated: false,
      productionQualified: false,
    },
  ]);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.ok(result.errors.includes('authentic-in-process-launch-profile-execution-required'));
});

test('initial launch gate rejects extra profiles instead of silently broadening scope', async () => {
  const profiles = [
    { storageMode: 'standalone', identityAuthority: 'first-party' },
    { storageMode: 'customer-owned', identityAuthority: 'delegated' },
    { storageMode: 'metadusk-mis', identityAuthority: 'first-party' },
  ];
  const runs = [];
  for (const profile of profiles) {
    runs.push(await runDiiStorageModeCell({
      ...profile,
      runners: {},
      requiredRunnerIds: ['identity-provider'],
    }));
  }
  const result = evaluateDiiInitialLaunchProfileRuns(runs);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.ok(result.errors.includes('exactly-two-initial-launch-profiles-required'));
});
