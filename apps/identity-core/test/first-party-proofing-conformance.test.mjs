import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { runFirstPartyProofingConformance } from '../src/first-party-proofing-conformance.mjs';

function fixture({ cleanupSucceeds = true } = {}) {
  const decisions = new Map();
  const idempotency = new Map();
  const subjects = new Map();
  const namespaceFor = key => key.split('|')[0].replace(/-tenant$/, '').replace(/-other$/, '');
  const repository = {
    async healthCheck() { return true; },
    async getProofingDecision({ tenantId, subjectRef }) {
      return decisions.get(tenantId + '|' + subjectRef) ?? null;
    },
    async bindProofingDecision(input) {
      const idemKey = input.tenantId + '|' + input.idempotencyKey;
      const fingerprint = createHash('sha256').update(JSON.stringify([
        input.tenantId,input.subjectRef,input.expectedProofingVersion,input.decisionId,
        input.evidenceRef,input.evidenceDigest,input.decision,input.issuer,
        input.assuranceLevel,input.decidedAt,
      ])).digest('hex');
      const prior = idempotency.get(idemKey);
      if (prior) {
        if (prior.fingerprint !== fingerprint) throw Object.assign(new Error(), { code: 'DII_IDEMPOTENCY_CONFLICT' });
        return prior.result;
      }
      if (subjects.get(input.tenantId + '|' + input.subjectRef) !== 'active') {
        throw Object.assign(new Error(), { code: 'DII_SUBJECT_NOT_ACTIVE' });
      }
      const key = input.tenantId + '|' + input.subjectRef;
      const current = decisions.get(key);
      const version = current?.proofingVersion ?? 0;
      if (version !== input.expectedProofingVersion) {
        throw Object.assign(new Error(), { code: 'DII_PROOFING_VERSION_CONFLICT' });
      }
      const next = Object.freeze({ ...input, proofingVersion: version + 1 });
      const result = Object.freeze({
        bound: true, tenantId: input.tenantId, subjectRef: input.subjectRef,
        decisionId: input.decisionId, proofingVersion: version + 1,
        auditReceipt: Object.freeze({ eventId: randomUUID(), occurredAt: new Date().toISOString() }),
      });
      decisions.set(key, next);
      idempotency.set(idemKey, { fingerprint, result });
      return result;
    },
    async verifyEvidenceReference({ tenantId, evidenceRef }) {
      const row = [...decisions.values()].find(value =>
        value.tenantId === tenantId && value.evidenceRef === evidenceRef);
      const active = row && subjects.get(row.tenantId + '|' + row.subjectRef) === 'active';
      return { verified: Boolean(active && row.decision === 'approved') };
    },
  };
  return {
    async createRepository({ namespace }) { return repository; },
    async setSubjectStatus({ tenantId, subjectRef, status }) {
      subjects.set(tenantId + '|' + subjectRef, status);
    },
    async cleanup({ namespace }) {
      if (!cleanupSucceeds) return false;
      for (const [key, row] of decisions) if (namespaceFor(key) === namespace) decisions.delete(key);
      for (const [key] of idempotency) if (namespaceFor(key) === namespace) idempotency.delete(key);
      for (const [key] of subjects) if (namespaceFor(key) === namespace) subjects.delete(key);
      return true;
    },
    async verifyCleanup({ namespace }) {
      return ![...decisions.keys(), ...idempotency.keys(), ...subjects.keys()]
        .some(key => namespaceFor(key) === namespace);
    },
  };
}

test('customer-owned first-party proofing conformance covers durable semantics and cleanup', async () => {
  const f = fixture();
  const report = await runFirstPartyProofingConformance(f);
  assert.equal(report.passed, true, JSON.stringify(report));
  assert.equal(report.checks.length, 12);
  assert.equal(report.checks.every(check => check.passed), true);
  assert.equal(report.evidenceAuthenticated, false);
  assert.equal(report.productionQualified, false);
});

test('failed synthetic cleanup prevents a passing proofing conformance report', async () => {
  const report = await runFirstPartyProofingConformance(fixture({ cleanupSucceeds: false }));
  assert.equal(report.passed, false);
  assert.equal(report.checks.at(-1).id, 'first-party-proofing-synthetic-cleanup');
  assert.equal(report.checks.at(-1).passed, false);
});

test('unreserved namespace fails closed without creating a repository', async () => {
  let invoked = false;
  const report = await runFirstPartyProofingConformance({
    namespace: 'real-customer-tenant',
    createRepository: async () => { invoked = true; },
    setSubjectStatus: async () => true, cleanup: async () => true, verifyCleanup: async () => true,
  });
  assert.equal(report.passed, false);
  assert.equal(invoked, false);
});
