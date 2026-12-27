import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresDiiProofingDecisionRepository } from '../src/postgres-dii-proofing-decision-repository.mjs';

function poolFor({ failAudit = false } = {}) {
  const decisions = new Map();
  const idempotency = new Map();
  const audit = [];
  const calls = [];
  const key = (tenantId, subjectRef) => tenantId + '|' + subjectRef;
  const idemKey = (tenantId, idempotencyKey) => tenantId + '|' + idempotencyKey;
  const pool = {
    calls,
    decisions,
    audit,
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (sql.startsWith('SELECT 1 FROM dii_proofing_decisions')) return { rows: [] };
      if (sql.startsWith('SELECT 1 FROM dii_proofing_decision_idempotency')) return { rows: [] };
      if (sql.startsWith('SELECT tenant_id,subject_ref,decision_id')) {
        const row = decisions.get(key(values[0], values[1]));
        return { rows: row ? [row] : [] };
      }
      throw new Error('Unexpected pool query: ' + sql);
    },
    async connect() {
      return {
        released: false,
        snapshot: null,
        async query(sql, values = []) {
          calls.push({ sql, values });
          if (sql === 'BEGIN') {
            this.snapshot = {
              decisions: new Map(decisions),
              idempotency: new Map(idempotency),
              audit: audit.slice(),
            };
            return { rows: [] };
          }
          if (sql === 'COMMIT') { this.snapshot = null; return { rows: [] }; }
          if (sql === 'ROLLBACK') {
            if (this.snapshot) {
              decisions.clear();
              for (const [key, value] of this.snapshot.decisions) decisions.set(key, value);
              idempotency.clear();
              for (const [key, value] of this.snapshot.idempotency) idempotency.set(key, value);
              audit.splice(0, audit.length, ...this.snapshot.audit);
              this.snapshot = null;
            }
            return { rows: [] };
          }
          if (sql.startsWith('SELECT pg_advisory_xact_lock')) return { rows: [] };
          if (sql.startsWith('SELECT request_fingerprint,result_json')) {
            const row = idempotency.get(idemKey(values[0], values[1]));
            return { rows: row ? [row] : [] };
          }
          if (sql.startsWith('SELECT proofing_version')) {
            const row = decisions.get(key(values[0], values[1]));
            return { rows: row ? [{ proofing_version: row.proofing_version }] : [] };
          }
          if (sql.startsWith('INSERT INTO dii_proofing_decisions')) {
            const mapKey = key(values[0], values[1]);
            const prior = decisions.get(mapKey);
            if (prior && prior.proofing_version !== values[10]) return { rows: [] };
            decisions.set(mapKey, {
              tenant_id: values[0], subject_ref: values[1], decision_id: values[2],
              evidence_ref: values[3], evidence_digest: values[4], decision: values[5],
              issuer: values[6], assurance_level: values[7],
              decided_at: new Date(values[8] * 1000), proofing_version: values[9],
              updated_at: new Date('2026-12-27T12:00:00.000Z'),
            });
            return { rows: [{ proofing_version: values[9] }] };
          }
          if (sql.startsWith('INSERT INTO dii_proofing_decision_audit')) {
            if (failAudit) throw new Error('audit write failed');
            const row = { audit_event_id: audit.length + 1, occurred_at: new Date('2026-12-27T12:00:00.000Z') };
            audit.push({ values, row });
            return { rows: [row] };
          }
          if (sql.startsWith('INSERT INTO dii_proofing_decision_idempotency')) {
            idempotency.set(idemKey(values[0], values[1]), {
              request_fingerprint: values[2],
              result_json: JSON.parse(values[3]),
            });
            return { rows: [] };
          }
          throw new Error('Unexpected client query: ' + sql);
        },
        release() { this.released = true; },
      };
    },
  };
  return pool;
}

const command = Object.freeze({
  tenantId: 'tenant-proofing-a',
  subjectRef: 'subject-reference-0001',
  decisionId: 'decision-reference-0001',
  evidenceRef: 'evidence-reference-0001',
  evidenceDigest: 'a'.repeat(64),
  decision: 'approved',
  issuer: 'customer-proofing-v1',
  assuranceLevel: 'substantial',
  decidedAt: 1798372800,
  expectedProofingVersion: 0,
  idempotencyKey: 'proofing-request-000001',
});

test('persists a tenant-scoped proofing decision, audit receipt and idempotency result atomically', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  const result = await repository.bindProofingDecision(command);
  assert.equal(result.bound, true);
  assert.equal(result.proofingVersion, 1);
  assert.equal(result.tenantId, command.tenantId);
  assert.equal(result.subjectRef, command.subjectRef);
  assert.equal(result.auditReceipt.eventId, '1');
  assert.equal(pool.decisions.size, 1);
  assert.equal(pool.audit.length, 1);
  assert.ok(pool.calls.some(call => call.sql === 'BEGIN'));
  assert.equal(pool.calls.at(-1).sql, 'COMMIT');
});

test('same idempotency key and command returns the original receipt without advancing the version', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  const first = await repository.bindProofingDecision(command);
  const replay = await repository.bindProofingDecision(command);
  assert.deepEqual(replay, first);
  assert.equal(pool.decisions.get(command.tenantId + '|' + command.subjectRef).proofing_version, 1);
  assert.equal(pool.audit.length, 1);
});

test('rejects idempotency-key reuse with different decision content', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  await repository.bindProofingDecision(command);
  await assert.rejects(
    repository.bindProofingDecision({ ...command, decision: 'review' }),
    { code: 'DII_IDEMPOTENCY_CONFLICT' },
  );
  assert.equal(pool.audit.length, 1);
});

test('rejects a stale proofing version and leaves the stored decision unchanged', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  await repository.bindProofingDecision(command);
  await assert.rejects(
    repository.bindProofingDecision({
      ...command,
      decisionId: 'decision-reference-0002',
      expectedProofingVersion: 0,
      idempotencyKey: 'proofing-request-000002',
    }),
    { code: 'DII_PROOFING_VERSION_CONFLICT' },
  );
  assert.equal(pool.decisions.get(command.tenantId + '|' + command.subjectRef).proofing_version, 1);
  assert.equal(pool.audit.length, 1);
});

test('isolates identical subject references across tenants', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  const first = await repository.bindProofingDecision(command);
  const second = await repository.bindProofingDecision({
    ...command,
    tenantId: 'tenant-proofing-b',
    idempotencyKey: 'proofing-request-000002',
  });
  assert.equal(first.proofingVersion, 1);
  assert.equal(second.proofingVersion, 1);
  assert.equal(pool.decisions.size, 2);
});

test('rolls back the decision when its audit receipt cannot be persisted', async () => {
  const pool = poolFor({ failAudit: true });
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  let connection;
  const connect = pool.connect;
  pool.connect = async () => {
    connection = await connect();
    return connection;
  };
  await assert.rejects(repository.bindProofingDecision(command), /audit write failed/);
  assert.ok(pool.calls.some(call => call.sql === 'ROLLBACK'));
  assert.equal(pool.decisions.size, 0, 'decision row must roll back with its failed audit receipt');
  assert.equal(connection.released, true);
});

test('rejects unsupported fields and invalid decision values before opening a transaction', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  await assert.rejects(repository.bindProofingDecision({ ...command, passwordHash: 'not-accepted' }),
    /unsupported fields/);
  await assert.rejects(repository.bindProofingDecision({ ...command, decision: 'pending' }),
    /decision value is invalid/);
  assert.equal(pool.calls.length, 0);
});

test('rejects proofing when the customer-owned subject lifecycle is not active', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, {
    assertSubjectActive: async ({ tenantId, subjectRef }) => {
      assert.equal(tenantId, command.tenantId);
      assert.equal(subjectRef, command.subjectRef);
      return false;
    },
  });
  await assert.rejects(repository.bindProofingDecision(command),
    { code: 'DII_SUBJECT_NOT_ACTIVE' });
  assert.equal(pool.decisions.size, 0);
  assert.equal(pool.audit.length, 0);
  assert.ok(pool.calls.some(call => call.sql === 'ROLLBACK'));
});

test('reads the persisted decision using both tenant and subject reference', async () => {
  const pool = poolFor();
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  await repository.bindProofingDecision(command);
  const result = await repository.getProofingDecision({
    tenantId: command.tenantId, subjectRef: command.subjectRef,
  });
  assert.equal(result.proofingVersion, 1);
  assert.equal(result.decision, 'approved');
  assert.equal(result.evidenceDigest, command.evidenceDigest);
});

test('health check fails closed when the customer proofing schema is unavailable', async () => {
  const pool = {
    query: async () => { throw new Error('missing schema'); },
    connect: async () => ({}),
  };
  const repository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive: async () => true });
  assert.equal(await repository.healthCheck(), false);
});
