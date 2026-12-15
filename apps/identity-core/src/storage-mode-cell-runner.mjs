import { randomUUID } from 'node:crypto';
import {
  DII_IDENTITY_AUTHORITIES,
  DII_STORAGE_MODE_CONFORMANCE_VERSION,
  DII_STORAGE_MODES,
  evaluateDiiStorageModeParity,
} from './storage-mode-conformance.mjs';
import { normalizeDiiRunnerEvidence } from './storage-mode-runner-evidence.mjs';

export const DII_STORAGE_MODE_CELL_RUNNER_VERSION = '1.0.0';

export const DII_STORAGE_MODE_RUNNER_IDS = Object.freeze([
  'identity-provider',
  'account-security',
  'metadata',
  'rate-limiter',
  'signing',
  'oidc-provider',
  'webauthn',
]);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Cell reports are accepted by the in-process matrix evaluator only when this
// module created them after awaiting runner functions. This is not a signature
// and is intentionally not represented as durable/portable provenance.
const executedCellReports = new WeakSet();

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
  requiredRunnerIds = DII_STORAGE_MODE_RUNNER_IDS,
}) {
  if (!DII_STORAGE_MODES.includes(storageMode) ||
      !DII_IDENTITY_AUTHORITIES.includes(identityAuthority)) {
    throw new TypeError('A supported storage mode and identity authority are required.');
  }
  const effectiveRunnerIds = requiredRunnerIds ?? [
    ...DII_STORAGE_MODE_RUNNER_IDS,
    ...(storageMode === 'standalone' && identityAuthority === 'first-party'
      ? ['portable-identity'] : []),
  ];
  if (!isRecord(runners) || !Array.isArray(effectiveRunnerIds) ||
      effectiveRunnerIds.length === 0 ||
      new Set(effectiveRunnerIds).size !== effectiveRunnerIds.length ||
      effectiveRunnerIds.some(id => ![...DII_STORAGE_MODE_RUNNER_IDS, 'portable-identity'].includes(id))) {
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

    if (!isRecord(report) || typeof report.runId !== 'string' ||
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
 * Evaluates six reports produced in this process by runDiiStorageModeCell().
 * Serialized/copied reports are deliberately rejected until a separate,
 * cryptographically verifiable CI-attestation contract is implemented.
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

  const allExecutionsObserved = cellRuns.length === 6 && cellRuns.every(run =>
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
      ...(!allExecutionsObserved ? ['six-authentic-in-process-cell-executions-required'] : []),
    ]),
  });
}
