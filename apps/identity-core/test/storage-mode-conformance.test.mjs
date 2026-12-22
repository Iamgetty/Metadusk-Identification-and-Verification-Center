import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DII_STORAGE_MODE_CONFORMANCE_VERSION,
  DII_STORAGE_MODES,
  DII_IDENTITY_AUTHORITIES,
  DII_REQUIRED_CONFORMANCE_CHECKS,
  evaluateDiiStorageModeParity,
} from '../src/storage-mode-conformance.mjs';

function completeReports() {
  return DII_STORAGE_MODES.flatMap(storageMode =>
    DII_IDENTITY_AUTHORITIES.map(identityAuthority => ({
      storageMode,
      identityAuthority,
      contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
      checks: DII_REQUIRED_CONFORMANCE_CHECKS.map(id => ({ id, passed: true })),
    })),
  );
}

test('requires all four storage/state arrangements across both independent authority profiles', () => {
  const result = evaluateDiiStorageModeParity(completeReports());
  assert.equal(result.status, 'parity-suite-passed');
  assert.equal(result.parityPassed, true);
  assert.equal(result.productionQualified, false);
  assert.equal(result.cells.length, 8);
});

test('missing a storage mode/authority cell prevents parity', () => {
  const reports = completeReports().filter(report =>
    !(report.storageMode === 'standalone' && report.identityAuthority === 'first-party'));
  const result = evaluateDiiStorageModeParity(reports);
  assert.equal(result.parityPassed, false);
  assert.equal(result.status, 'not-passed');
  assert.ok(result.errors.includes('missing-cell:standalone:first-party'));
});

test('one missing or failed capability prevents parity', () => {
  const reports = completeReports();
  reports[0].checks = reports[0].checks.filter(check => check.id !== 'sessions.revocation');
  const result = evaluateDiiStorageModeParity(reports);
  assert.equal(result.parityPassed, false);
  assert.ok(result.cells[0].failedChecks.includes('sessions.revocation'));
  assert.ok(result.errors.includes('missing-check:standalone:delegated:sessions.revocation'));
});

test('a failed check in any mode prevents parity', () => {
  const reports = completeReports();
  reports[4].checks.find(check => check.id === 'audit.history').passed = false;
  const result = evaluateDiiStorageModeParity(reports);
  assert.equal(result.parityPassed, false);
  assert.ok(result.cells[4].failedChecks.includes('audit.history'));
});

test('rejects duplicate cells, duplicate checks and contract-version mismatch', () => {
  const reports = completeReports();
  reports[0].checks.push({ id: 'identity.registration', passed: true });
  reports[1].contractVersion = '0.9.0';
  reports.push({ ...reports[2] });
  const result = evaluateDiiStorageModeParity(reports);
  assert.equal(result.parityPassed, false);
  assert.ok(result.errors.includes('duplicate-check:standalone:delegated:identity.registration'));
  assert.ok(result.errors.includes('contract-version-mismatch:standalone:first-party'));
  assert.ok(result.errors.includes('duplicate-cell:customer-owned:delegated'));
});

test('does not accept unsupported storage modes or authority profiles', () => {
  const reports = completeReports();
  reports.push({
    storageMode: 'dii-owned-postgres',
    identityAuthority: 'delegated',
    contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
    checks: [],
  });
  const result = evaluateDiiStorageModeParity(reports);
  assert.equal(result.parityPassed, false);
  assert.ok(result.errors.includes('unsupported-storage-mode-or-authority'));
});

test('non-array input fails closed without throwing', () => {
  const result = evaluateDiiStorageModeParity(null);
  assert.equal(result.parityPassed, false);
  assert.equal(result.productionQualified, false);
  assert.deepEqual(result.cells, []);
});

test('reports contain only check IDs and safe aggregate results', () => {
  const reports = completeReports();
  reports[0].tenantId = 'sensitive-tenant';
  reports[0].checks[0].credential = 'never-return-this';
  const result = evaluateDiiStorageModeParity(reports);
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes('sensitive-tenant'), false);
  assert.equal(serialized.includes('never-return-this'), false);
});
