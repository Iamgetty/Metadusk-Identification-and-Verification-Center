import test from 'node:test';
import assert from 'node:assert/strict';
import {
  runDiiStorageModeCell,
  evaluateDiiInitialLaunchProfileRuns,
} from '../src/storage-mode-cell-runner.mjs';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_STORAGE_MODES,
} from '../src/storage-mode-conformance.mjs';

const allProfiles = DII_STORAGE_MODES.flatMap(storageMode =>
  DII_IDENTITY_AUTHORITIES.map(identityAuthority => ({ storageMode, identityAuthority })),
);

test('initial launch gate evaluates all eight storage and identity-authority combinations', async () => {
  const runs = [];
  for (const profile of allProfiles) {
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
  assert.equal(result.profiles.length, 8);
  assert.equal(result.requiredProfiles.length, 8);
  assert.ok(result.errors.some(error => error.startsWith('launch-profile-coverage-incomplete:')));
  assert.equal(result.errors.some(error => error.startsWith('missing-launch-profile:')), false);
  assert.equal(result.errors.includes('exactly-eight-initial-launch-profiles-required'), false);
});

test('initial launch gate requires every exact authority/storage combination', () => {
  const result = evaluateDiiInitialLaunchProfileRuns([]);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.equal(result.profiles.length, 8);
  for (const profile of allProfiles) {
    assert.ok(result.errors.includes(
      'missing-launch-profile:' + profile.storageMode + ':' + profile.identityAuthority,
    ));
  }
  assert.equal(result.errors.includes('exactly-eight-initial-launch-profiles-required'), false);
});

test('initial launch gate rejects hand-authored or serialized cell reports', () => {
  const reports = allProfiles.map(profile => ({
    ...profile,
    runnerContractVersion: '1.0.0',
    status: 'coverage-complete-unverified',
    checks: Array.from({ length: 18 }, (_, index) => ({ id: 'check-' + index, passed: true })),
    evidenceAuthenticated: false,
    productionQualified: false,
  }));
  const result = evaluateDiiInitialLaunchProfileRuns(reports);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.ok(result.errors.includes('authentic-in-process-launch-profile-execution-required'));
  assert.ok(result.errors.some(error => error.startsWith('missing-launch-profile:')));
});

test('initial launch gate rejects duplicate or extra profiles instead of silently broadening scope', async () => {
  const runs = [];
  for (const profile of allProfiles) {
    runs.push(await runDiiStorageModeCell({
      ...profile,
      runners: {},
      requiredRunnerIds: ['identity-provider'],
    }));
  }
  runs.push(await runDiiStorageModeCell({
    storageMode: 'standalone',
    identityAuthority: 'first-party',
    runners: {},
    requiredRunnerIds: ['identity-provider'],
  }));

  const result = evaluateDiiInitialLaunchProfileRuns(runs);
  assert.equal(result.initialLaunchProfilesPassed, false);
  assert.ok(result.errors.includes('duplicate-launch-profile:standalone:first-party'));
  assert.ok(result.errors.includes('exactly-eight-initial-launch-profiles-required'));
});
