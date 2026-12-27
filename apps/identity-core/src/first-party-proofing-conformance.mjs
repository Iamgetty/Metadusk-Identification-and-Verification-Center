import { randomUUID, createHash } from 'node:crypto';
import { createCustomerPostgresProofingVerifier } from '../adapters/customer-postgres-proofing-verifier.mjs';

const SCENARIOS = Object.freeze([
  'first-party-proofing-health',
  'first-party-proofing-approved-decision-and-audit',
  'first-party-proofing-fresh-adapter-restart',
  'first-party-proofing-idempotent-retry',
  'first-party-proofing-idempotency-payload-conflict',
  'first-party-proofing-stale-version-conflict',
  'first-party-proofing-review-not-verified',
  'first-party-proofing-rejected-not-verified',
  'first-party-proofing-tenant-isolation',
  'first-party-proofing-suspension-invalidates-evidence',
  'first-party-proofing-suspended-subject-write-denied',
  'first-party-proofing-synthetic-cleanup',
]);
const RESERVED_NAMESPACE = /^dii-proof-conformance-[0-9a-f-]{36}$/i;
const opaque = (namespace, label) => namespace + '-' + label + '-' + randomUUID();
const digest = value => createHash('sha256').update(value, 'utf8').digest('hex');

export async function runFirstPartyProofingConformance({
  createRepository, setSubjectStatus, cleanup, verifyCleanup,
  namespace = 'dii-proof-conformance-' + randomUUID(),
} = {}) {
  const runId = randomUUID();
  const checks = [];
  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));
  let cleanupPassed = false;
  if (!RESERVED_NAMESPACE.test(namespace) ||
      typeof createRepository !== 'function' ||
      typeof setSubjectStatus !== 'function' ||
      typeof cleanup !== 'function' ||
      typeof verifyCleanup !== 'function') {
    for (const id of SCENARIOS) record(id, false);
    return Object.freeze({ runId, passed: false, checks: Object.freeze(checks),
      evidenceAuthenticated: false, productionQualified: false });
  }
  const tenantId = namespace + '-tenant';
  const subjectRef = opaque(namespace, 'subject');
  const evidenceRef = opaque(namespace, 'evidence-approved');
  const approved = Object.freeze({
    tenantId, subjectRef, decisionId: opaque(namespace, 'decision-approved'),
    evidenceRef, evidenceDigest: digest(opaque(namespace, 'synthetic-evidence-input')),
    decision: 'approved', issuer: 'dii-conformance', assuranceLevel: 'substantial',
    decidedAt: 1893456000, expectedProofingVersion: 0,
    idempotencyKey: opaque(namespace, 'idempotency-approved'),
  });
  try {
    await setSubjectStatus({ namespace, tenantId, subjectRef, status: 'active' });
    const repository = await createRepository({ namespace });
    const verifier = createCustomerPostgresProofingVerifier({ repository });
    record(SCENARIOS[0], await repository.healthCheck() === true);
    const bound = await repository.bindProofingDecision(approved);
    record(SCENARIOS[1], bound.bound === true && bound.proofingVersion === 1 &&
      typeof bound.auditReceipt?.eventId === 'string' &&
      Number.isFinite(Date.parse(bound.auditReceipt?.occurredAt)) &&
      (await verifier.verify({ tenantId, proofingReference: evidenceRef })).verified === true);
    const restarted = await createRepository({ namespace });
    const recovered = await restarted.getProofingDecision({ tenantId, subjectRef });
    record(SCENARIOS[2], recovered?.proofingVersion === 1 &&
      recovered?.evidenceRef === evidenceRef && recovered?.decision === 'approved');
    const retry = await restarted.bindProofingDecision(approved);
    record(SCENARIOS[3], retry.proofingVersion === bound.proofingVersion &&
      retry.auditReceipt?.eventId === bound.auditReceipt?.eventId);
    let idempotencyConflict = false;
    try { await restarted.bindProofingDecision({ ...approved, decision: 'rejected' }); }
    catch (error) { idempotencyConflict = error?.code === 'DII_IDEMPOTENCY_CONFLICT'; }
    record(SCENARIOS[4], idempotencyConflict);
    let versionConflict = false;
    try {
      await restarted.bindProofingDecision({
        ...approved, decisionId: opaque(namespace, 'stale-decision'),
        evidenceRef: opaque(namespace, 'stale-evidence'),
        idempotencyKey: opaque(namespace, 'stale-idempotency'),
      });
    } catch (error) { versionConflict = error?.code === 'DII_PROOFING_VERSION_CONFLICT'; }
    record(SCENARIOS[5], versionConflict);
    const reviewRef = opaque(namespace, 'evidence-review');
    await restarted.bindProofingDecision({
      ...approved, decisionId: opaque(namespace, 'decision-review'),
      evidenceRef: reviewRef, decision: 'review', expectedProofingVersion: 1,
      idempotencyKey: opaque(namespace, 'idempotency-review'),
    });
    record(SCENARIOS[6], (await verifier.verify({ tenantId, proofingReference: reviewRef })).verified === false);
    const rejectedRef = opaque(namespace, 'evidence-rejected');
    await restarted.bindProofingDecision({
      ...approved, decisionId: opaque(namespace, 'decision-rejected'),
      evidenceRef: rejectedRef, decision: 'rejected', expectedProofingVersion: 2,
      idempotencyKey: opaque(namespace, 'idempotency-rejected'),
    });
    record(SCENARIOS[7], (await verifier.verify({ tenantId, proofingReference: rejectedRef })).verified === false);
    record(SCENARIOS[8], (await verifier.verify({
      tenantId: namespace + '-other-tenant', proofingReference: evidenceRef,
    })).verified === false);
    const finalApprovedRef = opaque(namespace, 'evidence-final-approved');
    await restarted.bindProofingDecision({
      ...approved, decisionId: opaque(namespace, 'decision-final-approved'),
      evidenceRef: finalApprovedRef, expectedProofingVersion: 3,
      idempotencyKey: opaque(namespace, 'idempotency-final-approved'),
    });
    await setSubjectStatus({ namespace, tenantId, subjectRef, status: 'suspended' });
    record(SCENARIOS[9], (await verifier.verify({
      tenantId, proofingReference: finalApprovedRef,
    })).verified === false);
    let suspendedWriteDenied = false;
    try {
      await restarted.bindProofingDecision({
        ...approved, decisionId: opaque(namespace, 'decision-suspended'),
        evidenceRef: opaque(namespace, 'evidence-suspended'), expectedProofingVersion: 4,
        idempotencyKey: opaque(namespace, 'idempotency-suspended'),
      });
    } catch (error) { suspendedWriteDenied = error?.code === 'DII_SUBJECT_NOT_ACTIVE'; }
    record(SCENARIOS[10], suspendedWriteDenied);
  } catch {
    for (const id of SCENARIOS.slice(0, -1)) {
      if (!checks.some(check => check.id === id)) record(id, false);
    }
  } finally {
    try {
      cleanupPassed = await cleanup({ namespace }) === true &&
        await verifyCleanup({ namespace }) === true;
    } catch { cleanupPassed = false; }
    record(SCENARIOS[11], cleanupPassed);
  }
  return Object.freeze({
    runId, passed: checks.length === SCENARIOS.length && checks.every(check => check.passed),
    checks: Object.freeze(checks), evidenceAuthenticated: false, productionQualified: false,
  });
}
