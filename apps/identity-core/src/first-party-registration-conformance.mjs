import { randomUUID } from 'node:crypto';
import { runDiiMasRegistrationRepositoryContract } from './dii-mas-registration-repository-contract.mjs';

const SCENARIOS = Object.freeze([
  ['first-party-registration-atomic-create', 'atomic-create'],
  ['first-party-registration-idempotent-retry', 'idempotent-retry'],
  ['first-party-registration-payload-conflict', 'changed-payload-conflict'],
  ['first-party-registration-client-isolation', 'client-scope-isolation'],
  ['first-party-registration-tenant-isolation', 'tenant-scope-isolation'],
  ['first-party-registration-concurrent-single-subject', 'concurrent-single-subject'],
  ['first-party-registration-cross-instance-single-subject', 'cross-instance-concurrent-single-subject'],
  ['first-party-registration-restart-recovery', 'restart-recovery'],
]);

const RESERVED_NAMESPACE = /^dii-reg-conformance-[0-9a-f-]{36}$/i;

/**
 * Runs the existing DII MAS registration repository contract against a
 * protected, isolated customer-owned PostgreSQL test adapter.
 *
 * The fixture must connect only to a staging/test database, return fresh
 * repository instances over the same durable test store, and remove every
 * synthetic row belonging to namespace during cleanup. No MAS credentials,
 * verifiers, authenticators, sessions or signing keys are accepted here.
 */
export async function runFirstPartyRegistrationConformance({
  createRepository,
  cleanup,
  verifyCleanup,
  namespace = 'dii-reg-conformance-' + randomUUID(),
} = {}) {
  const runId = randomUUID();
  const checks = [];
  let cleanupPassed = false;
  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));

  if (!RESERVED_NAMESPACE.test(namespace) ||
      typeof createRepository !== 'function' ||
      typeof cleanup !== 'function' ||
      typeof verifyCleanup !== 'function') {
    for (const [id] of SCENARIOS) record(id, false);
    record('first-party-registration-synthetic-cleanup', false);
    return Object.freeze({
      runId, passed: false, checks: Object.freeze(checks),
      evidenceAuthenticated: false, productionQualified: false,
    });
  }

  try {
    const result = await runDiiMasRegistrationRepositoryContract({
      createRepository,
      namespace,
    });
    const observed = new Set(result.scenarios);
    for (const [id, scenario] of SCENARIOS) record(id, result.status === 'adapter-contract-passed' && observed.has(scenario));
  } catch {
    for (const [id] of SCENARIOS) record(id, false);
  } finally {
    try {
      cleanupPassed = await cleanup({ namespace }) === true &&
        await verifyCleanup({ namespace }) === true;
    } catch {
      cleanupPassed = false;
    }
    record('first-party-registration-synthetic-cleanup', cleanupPassed);
  }

  return Object.freeze({
    runId,
    passed: cleanupPassed && checks.length === SCENARIOS.length + 1 &&
      checks.every(check => check.passed),
    checks: Object.freeze(checks),
    evidenceAuthenticated: false,
    productionQualified: false,
  });
}
