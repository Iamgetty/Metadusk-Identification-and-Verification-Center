import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresDiiProofingDecisionRepository } from '../src/postgres-dii-proofing-decision-repository.mjs';

const input = Object.freeze({
  tenantId: 'tenant-proofing-a',
  evidenceRef: 'evidence-reference-0001',
});

function verificationPool({ decision = 'approved', subjectActive = true, found = true } = {}) {
  const calls = [];
  const row = {
    tenant_id: input.tenantId,
    subject_ref: 'subject-reference-0001',
    decision_id: 'decision-reference-0001',
    evidence_ref: input.evidenceRef,
    evidence_digest: Buffer.from('a'.repeat(64), 'hex'),
    decision,
    issuer: 'customer-proofing-v1',
    assurance_level: 'substantial',
    decided_at: new Date('2026-12-27T10:00:00.000Z'),
    proofing_version: 1,
    updated_at: new Date('2026-12-27T10:00:00.000Z'),
  };
  const pool = {
    calls,
    async query() { return { rows: [] }; },
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ sql, values });
          if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] };
          if (sql.includes('FROM dii_proofing_decisions') && sql.includes('FOR SHARE')) {
            return { rows: found ? [row] : [] };
          }
          throw new Error('Unexpected verification query: ' + sql);
        },
        release() { calls.push({ sql: 'RELEASE' }); },
      };
    },
  };
  return { pool, calls, row, subjectActive };
}

test('verifies only an approved decision for an active customer subject', async () => {
  const fixture = verificationPool();
  let lifecycleClient;
  const repository = new PostgresDiiProofingDecisionRepository(fixture.pool, {
    assertSubjectActive: async ({ client, tenantId, subjectRef }) => {
      lifecycleClient = client;
      assert.equal(tenantId, input.tenantId);
      assert.equal(subjectRef, fixture.row.subject_ref);
      return fixture.subjectActive;
    },
  });
  const result = await repository.verifyEvidenceReference(input);
  assert.deepEqual(result, {
    verified: true,
    tenantId: input.tenantId,
    proofingReference: input.evidenceRef,
    subject: fixture.row.subject_ref,
    assuranceLevel: 'substantial',
    verifiedAt: new Date('2026-12-27T10:00:00.000Z').getTime(),
  });
  assert.ok(fixture.calls.some(call => call.sql === 'BEGIN'));
  assert.ok(fixture.calls.some(call => call.sql.includes('FOR SHARE') &&
    call.values[0] === input.tenantId && call.values[1] === input.evidenceRef));
  assert.ok(fixture.calls.some(call => call.sql === 'COMMIT'));
  assert.ok(fixture.calls.some(call => call.sql === 'RELEASE'));
  assert.ok(lifecycleClient);
});

test('fails closed for missing, rejected, review and inactive-subject proofing records', async () => {
  for (const options of [
    { found: false },
    { decision: 'rejected' },
    { decision: 'review' },
    { subjectActive: false },
  ]) {
    const fixture = verificationPool(options);
    const repository = new PostgresDiiProofingDecisionRepository(fixture.pool, {
      assertSubjectActive: async () => fixture.subjectActive,
    });
    const result = await repository.verifyEvidenceReference(input);
    assert.equal(result.verified, false);
    assert.equal(result.tenantId, input.tenantId);
    assert.equal(result.proofingReference, input.evidenceRef);
    assert.ok(fixture.calls.some(call => call.sql === 'COMMIT'));
  }
});

test('rolls back and releases the customer connection when lifecycle verification fails', async () => {
  const fixture = verificationPool();
  const repository = new PostgresDiiProofingDecisionRepository(fixture.pool, {
    assertSubjectActive: async () => { throw new Error('customer lifecycle unavailable'); },
  });
  await assert.rejects(repository.verifyEvidenceReference(input), /customer lifecycle unavailable/);
  assert.ok(fixture.calls.some(call => call.sql === 'ROLLBACK'));
  assert.ok(fixture.calls.some(call => call.sql === 'RELEASE'));
});

test('rejects malformed tenant or evidence references before opening a connection', async () => {
  const fixture = verificationPool();
  const repository = new PostgresDiiProofingDecisionRepository(fixture.pool, {
    assertSubjectActive: async () => true,
  });
  await assert.rejects(repository.verifyEvidenceReference({ ...input, tenantId: '../other' }),
    /tenantId is invalid/);
  await assert.rejects(repository.verifyEvidenceReference({ ...input, evidenceRef: 'short' }),
    /evidenceRef is invalid/);
  assert.equal(fixture.calls.length, 0);
});
