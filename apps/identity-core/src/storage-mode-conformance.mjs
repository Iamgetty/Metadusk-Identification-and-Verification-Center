/**
 * Shared parity evaluator for DII's four storage/state arrangements and two
 * independent identity-authority profiles.
 *
 * This evaluator checks report completeness and equality of required coverage.
 * It is not an evidence verifier and never grants production qualification.
 */
export const DII_STORAGE_MODE_CONFORMANCE_VERSION = '1.0.0';
export const DII_STORAGE_MODES = Object.freeze([
  'standalone', 'customer-owned', 'metadusk-mis', 'dii-state-authority',
]);
export const DII_IDENTITY_AUTHORITIES = Object.freeze([
  'delegated', 'first-party',
]);
export const DII_REQUIRED_CONFORMANCE_CHECKS = Object.freeze([
  'identity.registration',
  'identity.proofing',
  'identity.authentication',
  'identity.lifecycle',
  'mfa.enrollment',
  'mfa.challenge',
  'mfa.recovery',
  'sessions.validation',
  'sessions.expiry',
  'sessions.revocation',
  'oauth.oidc.state-and-consent',
  'audit.history',
  'privacy.export',
  'privacy.deletion',
  'tenant.isolation',
  'abuse.controls',
  'signing',
  'signing.key-rotation',
]);

const expectedCells = () => DII_STORAGE_MODES.flatMap(storageMode =>
  DII_IDENTITY_AUTHORITIES.map(identityAuthority => ({ storageMode, identityAuthority })),
);
const cellKey = ({ storageMode, identityAuthority }) => storageMode + ':' + identityAuthority;

/**
 * Input is an array of eight synthetic conformance cell reports. Each cell has:
 * { storageMode, identityAuthority, contractVersion, checks: [{ id, passed }] }
 *
 * Check details, identities, tenant identifiers, credentials and raw provider
 * errors are deliberately not accepted or returned.
 */
export function evaluateDiiStorageModeParity(reports) {
  const errors = [];
  const cells = new Map();
  if (!Array.isArray(reports)) {
    return Object.freeze({
      contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
      status: 'not-passed',
      parityPassed: false,
      productionQualified: false,
      errors: Object.freeze(['reports-must-be-an-array']),
      cells: Object.freeze([]),
    });
  }

  for (const report of reports) {
    if (!report || typeof report !== 'object' || Array.isArray(report)) {
      errors.push('invalid-cell-report');
      continue;
    }
    const { storageMode, identityAuthority } = report;
    if (!DII_STORAGE_MODES.includes(storageMode) ||
        !DII_IDENTITY_AUTHORITIES.includes(identityAuthority)) {
      errors.push('unsupported-storage-mode-or-authority');
      continue;
    }
    const key = cellKey(report);
    if (cells.has(key)) {
      errors.push('duplicate-cell:' + key);
      continue;
    }
    cells.set(key, report);
  }

  const cellResults = expectedCells().map(expected => {
    const key = cellKey(expected);
    const report = cells.get(key);
    if (!report) {
      errors.push('missing-cell:' + key);
      return Object.freeze({ ...expected, status: 'missing', passedChecks: 0, requiredChecks: DII_REQUIRED_CONFORMANCE_CHECKS.length, failedChecks: Object.freeze([...DII_REQUIRED_CONFORMANCE_CHECKS]) });
    }
    if (report.contractVersion !== DII_STORAGE_MODE_CONFORMANCE_VERSION) {
      errors.push('contract-version-mismatch:' + key);
    }
    const supplied = new Map();
    if (!Array.isArray(report.checks)) {
      errors.push('checks-must-be-an-array:' + key);
    } else {
      for (const check of report.checks) {
        if (!check || typeof check !== 'object' || Array.isArray(check) ||
            typeof check.id !== 'string' ||
            !DII_REQUIRED_CONFORMANCE_CHECKS.includes(check.id)) {
          errors.push('invalid-check:' + key);
          continue;
        }
        if (supplied.has(check.id)) {
          errors.push('duplicate-check:' + key + ':' + check.id);
          continue;
        }
        supplied.set(check.id, check.passed === true);
      }
    }
    const failedChecks = DII_REQUIRED_CONFORMANCE_CHECKS.filter(id => supplied.get(id) !== true);
    for (const id of DII_REQUIRED_CONFORMANCE_CHECKS) {
      if (!supplied.has(id)) errors.push('missing-check:' + key + ':' + id);
    }
    return Object.freeze({
      ...expected,
      status: failedChecks.length === 0 && report.contractVersion === DII_STORAGE_MODE_CONFORMANCE_VERSION ? 'passed' : 'not-passed',
      passedChecks: DII_REQUIRED_CONFORMANCE_CHECKS.length - failedChecks.length,
      requiredChecks: DII_REQUIRED_CONFORMANCE_CHECKS.length,
      failedChecks: Object.freeze(failedChecks),
    });
  });

  const parityPassed = errors.length === 0 && cellResults.every(cell => cell.status === 'passed');
  return Object.freeze({
    contractVersion: DII_STORAGE_MODE_CONFORMANCE_VERSION,
    status: parityPassed ? 'parity-suite-passed' : 'not-passed',
    parityPassed,
    // Production qualification is a separate gated decision requiring verified
    // CI provenance, security review and live-mode-specific operational evidence.
    productionQualified: false,
    requiredStorageModes: DII_STORAGE_MODES,
    requiredIdentityAuthorities: DII_IDENTITY_AUTHORITIES,
    requiredChecks: DII_REQUIRED_CONFORMANCE_CHECKS.length,
    errors: Object.freeze([...errors]),
    cells: Object.freeze(cellResults),
  });
}
