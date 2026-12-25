import { randomUUID } from 'node:crypto';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_STORAGE_MODE_CONFORMANCE_VERSION,
  DII_STORAGE_MODES,
  evaluateDiiStorageModeParity,
} from './storage-mode-conformance.mjs';
import { normalizeDiiRunnerEvidence } from './storage-mode-runner-evidence.mjs';
import { runnerSupportsDiiProfile } from './storage-mode-runner-applicability.mjs';
import { DII_PROCESS_RUNNER_ENVELOPE_VERSION } from './storage-mode-process-runners.mjs';

export const DII_STORAGE_MODE_CELL_RUNNER_VERSION = '1.0.0';

export const DII_STORAGE_MODE_RUNNER_IDS = Object.freeze([
  'identity-provider',
  'audit-history',
  'privacy-export',
  'privacy-deletion',
  'account-security',
  'metadata',
  'rate-limiter',
  'signing',
  'oidc-provider',
  'webauthn',
  'delegated-registration-lifecycle',
  'portable-identity',
]);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Cell reports are accepted by the in-process matrix evaluator only when this
// module created them after awaiting runner functions. This is not a signature
// and is intentionally not represented as durable/portable provenance.
const executedCellReports = new WeakSet();

const INITIAL_LAUNCH_PROFILES = Object.freeze(DII_STORAGE_MODES.flatMap(storageMode =>
  DII_IDENTITY_AUTHORITIES.map(identityAuthority => Object.freeze({ storageMode, identityAuthority })),
));
const cellKey = run => run.storageMode + ':' + run.identityAuthority;

/**
 * Executes one storage-mode/identity-authority cell using caller-supplied,
 * already-configured synthetic runner functions.
 *
 * Each check comes from a runner function actually awaited during this call.
 * Missing, malformed, duplicated or throwing runners remain incomplete/failed.
 * This is not a production evidence verifier.
 */
export async function runDiiStorageModeCell({
  storageMode,
  identityAuthority,
  runners,
  requiredRunnerIds,
}) {
  if (!DII_STORAGE_MODES.includes(storageMode) ||
      !DII_IDENTITY_AUTHORITIES.includes(identityAuthority)) {
    throw new TypeError('A supported storage mode and identity authority are required.');
  }
  const effectiveRunnerIds = requiredRunnerIds ?? DII_STORAGE_MODE_RUNNER_IDS.filter(id =>
    runnerSupportsDiiProfile(id, storageMode, identityAuthority),
  );
  if (!isRecord(runners) || !Array.isArray(effectiveRunnerIds) ||
      effectiveRunnerIds.length === 0 ||
      new Set(effectiveRunnerIds).size !== effectiveRunnerIds.length ||
      effectiveRunnerIds.some(id => !DII_STORAGE_MODE_RUNNER_IDS.includes(id)) ||
      effectiveRunnerIds.some(id => !runnerSupportsDiiProfile(id, storageMode, identityAuthority))) {
    throw new TypeError('A valid runner registry and unique required runner IDs are required.');
  }

  const cellRunId = randomUUID();
  const sourceReports = [];
  const executionErrors = [];
  const seenRunIds = new Set();

  for (const runnerId of effectiveRunnerIds) {
    const runner = runners[runnerId];
    if (typeof runner !== 'function') {
      executionErrors.push('runner-not-configured:' + runnerId);
      continue;
    }

    let report;
    try {
      report = await runner(Object.freeze({
        storageMode,
        identityAuthority,
        cellRunId,
      }));
    } catch {
      executionErrors.push('runner-execution-failed:' + runnerId);
      continue;
    }

    if (!isRecord(report) ||
        report.runnerContractVersion !== DII_PROCESS_RUNNER_ENVELOPE_VERSION ||
        report.runnerId !== runnerId ||
        report.storageMode !== storageMode ||
        report.identityAuthority !== identityAuthority ||
        report.cellRunId !== cellRunId) {
      executionErrors.push('runner-report-envelope-invalid:' + runnerId);
      continue;
    }
    if (typeof report.runId !== 'string' ||
        !UUID.test(report.runId) || seenRunIds.has(report.runId) ||
        typeof report.passed !== 'boolean' || !Array.isArray(report.checks)) {
      executionErrors.push('runner-report-invalid:' + runnerId);
      continue;
    }
    seenRunIds.add(report.runId);
    sourceReports.push({ runnerId, report });
  }

  const normalized = normalizeDiiRunnerEvidence(sourceReports, { storageMode, identityAuthority });
  const checks = normalized.checks.map(check => Object.freeze({
    id: check.id,
    passed: check.passed === true,
  }));
  const failedChecks = checks.filter(check => !check.passed).map(check => check.id);
  const result = {
    contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
    runnerContractVersion: DII_STORAGE_MODE_CELL_RUNNER_VERSION,
    cellRunId,
    storageMode,
    identityAuthority,
    status: executionErrors.length === 0 && normalized.status === 'coverage-complete-unverified'
      ? 'coverage-complete-unverified'
      : 'incomplete-or-failed',
    checks: Object.freeze(checks),
    failedChecks: Object.freeze(failedChecks),
    sourceRuns: Object.freeze(sourceReports.map(({ runnerId, report }) => Object.freeze({
      runnerId,
      runnerContractVersion: report.runnerContractVersion,
      storageMode: report.storageMode,
      identityAuthority: report.identityAuthority,
      cellRunId: report.cellRunId,
      runId: report.runId,
    }))),
    errors: Object.freeze([...executionErrors, ...normalized.errors]),
    evidenceAuthenticated: false,
    productionQualified: false,
  };
  executedCellReports.add(result);
  return Object.freeze(result);
}

/**
 * Evaluates the eight storage-mode/identity-authority combinations. This reports
 * synthetic parity coverage only; it never qualifies production.
 */
export function evaluateDiiStorageModeCellRuns(cellRuns) {
  if (!Array.isArray(cellRuns)) {
    return Object.freeze({
      status: 'not-passed',
      parityPassed: false,
      evidenceAuthenticated: false,
      productionQualified: false,
      errors: Object.freeze(['cell-runs-must-be-an-array']),
      cells: Object.freeze([]),
    });
  }

  const allExecutionsObserved = cellRuns.length === 8 && cellRuns.every(run =>
    isRecord(run) &&
    executedCellReports.has(run) &&
    run.runnerContractVersion === DII_STORAGE_MODE_CELL_RUNNER_VERSION &&
    run.evidenceAuthenticated === false &&
    run.productionQualified === false &&
    run.status === 'coverage-complete-unverified'
  );
  const reports = cellRuns.map(run => isRecord(run) ? ({
    storageMode: run.storageMode,
    identityAuthority: run.identityAuthority,
    contractVersion: run.contractVersion,
    checks: Array.isArray(run.checks) ? run.checks : [],
  }) : run);
  const result = evaluateDiiStorageModeParity(reports);
  const parityPassed = result.parityPassed && allExecutionsObserved;

  return Object.freeze({
    ...result,
    status: parityPassed ? 'parity-observed-unverified' : 'not-passed',
    parityPassed,
    evidenceAuthenticated: false,
    productionQualified: false,
    errors: Object.freeze([
      ...result.errors,
      ...(!allExecutionsObserved ? ['eight-authentic-in-process-cell-executions-required'] : []),
    ]),
  });
}

/**
 * Evaluates all eight owner-approved launch profiles. The four technical
 * storage/state arrangements (standalone, customer-owned, MIS and opt-in DII
 * State Authority) are each evaluated with first-party and delegated authority.
 * The opt-in State Authority profile does not satisfy standalone requirements.
 *
 * The result is synthetic coverage evidence only; it never qualifies production.
 */
export function evaluateDiiInitialLaunchProfileRuns(cellRuns) {
  if (!Array.isArray(cellRuns)) {
    return Object.freeze({
      status: 'not-passed',
      initialLaunchProfilesPassed: false,
      evidenceAuthenticated: false,
      productionQualified: false,
      allModesParityQualified: false,
      errors: Object.freeze(['cell-runs-must-be-an-array']),
      profiles: Object.freeze([]),
    });
  }

  const byKey = new Map();
  const errors = [];
  for (const run of cellRuns) {
    if (!isRecord(run) || !executedCellReports.has(run) ||
        run.runnerContractVersion !== DII_STORAGE_MODE_CELL_RUNNER_VERSION ||
        run.evidenceAuthenticated !== false || run.productionQualified !== false) {
      errors.push('authentic-in-process-launch-profile-execution-required');
      continue;
    }
    const key = cellKey(run);
    if (byKey.has(key)) errors.push('duplicate-launch-profile:' + key);
    else byKey.set(key, run);
  }

  const profiles = INITIAL_LAUNCH_PROFILES.map(expected => {
    const key = cellKey(expected);
    const run = byKey.get(key);
    if (!run) {
      errors.push('missing-launch-profile:' + key);
      return Object.freeze({
        ...expected,
        status: 'missing',
        passedChecks: 0,
        requiredChecks: 18,
        failedChecks: Object.freeze(['profile-not-executed']),
      });
    }
    const failedChecks = run.checks.filter(check => check.passed !== true).map(check => check.id);
    const passed = run.status === 'coverage-complete-unverified' &&
      failedChecks.length === 0 && run.checks.length === 18;
    if (!passed) errors.push('launch-profile-coverage-incomplete:' + key);
    return Object.freeze({
      ...expected,
      status: passed ? 'coverage-complete-unverified' : 'incomplete-or-failed',
      passedChecks: run.checks.length - failedChecks.length,
      requiredChecks: 18,
      failedChecks: Object.freeze(failedChecks),
      sourceRuns: run.sourceRuns,
    });
  });

  const exactProfileSet = cellRuns.length === 8 && byKey.size === 8;
  if (!exactProfileSet) errors.push('exactly-eight-initial-launch-profiles-required');
  const initialLaunchProfilesPassed = errors.length === 0 &&
    profiles.every(profile => profile.status === 'coverage-complete-unverified');

  return Object.freeze({
    status: initialLaunchProfilesPassed ? 'initial-launch-coverage-observed-unverified' : 'not-passed',
    initialLaunchProfilesPassed,
    requiredProfiles: INITIAL_LAUNCH_PROFILES,
    profiles: Object.freeze(profiles),
    errors: Object.freeze(errors),
    evidenceAuthenticated: false,
    productionQualified: false,
    // Passing synthetic coverage is not production qualification.
    allModesParityQualified: false,
  });
}
