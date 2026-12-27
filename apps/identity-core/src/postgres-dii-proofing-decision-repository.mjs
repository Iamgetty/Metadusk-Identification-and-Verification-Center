import { createHash } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const OPAQUE_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$/;

function requiredText(value, name, pattern, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value || !pattern.test(value)) {
    throw new TypeError(name + ' is invalid.');
  }
}

function validateDecision(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('A proofing decision command is required.');
  }
  const allowed = [
    'tenantId', 'subjectRef', 'decisionId', 'evidenceRef', 'evidenceDigest',
    'decision', 'issuer', 'assuranceLevel', 'decidedAt',
    'expectedProofingVersion', 'idempotencyKey',
  ];
  if (Object.keys(input).some(key => !allowed.includes(key))) {
    throw new TypeError('Proofing decision command contains unsupported fields.');
  }
  requiredText(input.tenantId, 'tenantId', TENANT, 128);
  requiredText(input.subjectRef, 'subjectRef', OPAQUE_REF, 256);
  requiredText(input.decisionId, 'decisionId', OPAQUE_REF, 256);
  requiredText(input.evidenceRef, 'evidenceRef', OPAQUE_REF, 256);
  if (typeof input.evidenceDigest !== 'string' || !/^[a-f0-9]{64}$/.test(input.evidenceDigest)) {
    throw new TypeError('evidenceDigest must be a SHA-256 hex digest.');
  }
  if (!['approved', 'rejected', 'review'].includes(input.decision)) {
    throw new TypeError('Proofing decision value is invalid.');
  }
  requiredText(input.issuer, 'issuer', /^[A-Za-z0-9._:-]{1,128}$/, 128);
  if (!['low', 'substantial', 'high'].includes(input.assuranceLevel)) {
    throw new TypeError('Proofing assurance level is invalid.');
  }
  if (!Number.isSafeInteger(input.decidedAt) || input.decidedAt < 1 || input.decidedAt > 253402300799 ||
      !Number.isSafeInteger(input.expectedProofingVersion) || input.expectedProofingVersion < 0 ||
      input.expectedProofingVersion >= Number.MAX_SAFE_INTEGER) {
    throw new TypeError('Proofing decision version or timestamp is invalid.');
  }
  if (typeof input.idempotencyKey !== 'string' ||
      input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256 ||
      input.idempotencyKey.trim() !== input.idempotencyKey) {
    throw new TypeError('Proofing decision idempotency key is invalid.');
  }
  return input;
}

function fingerprint(input) {
  const canonical = JSON.stringify([
    input.tenantId, input.subjectRef, input.expectedProofingVersion,
    input.decisionId, input.evidenceRef, input.evidenceDigest,
    input.decision, input.issuer, input.assuranceLevel, input.decidedAt,
  ]);
  return createHash('sha256').update(canonical, 'utf8').digest();
}

function sameDigest(left, right) {
  return Buffer.isBuffer(left) && left.length === right.length && left.equals(right);
}

function decisionFromRow(row) {
  if (!row) return null;
  const proofingVersion = Number(row.proofing_version);
  if (!Number.isSafeInteger(proofingVersion) || proofingVersion < 1) {
    throw new Error('Persisted proofing version is invalid.');
  }
  return Object.freeze({
    tenantId: row.tenant_id,
    subjectRef: row.subject_ref,
    decisionId: row.decision_id,
    evidenceRef: row.evidence_ref,
    evidenceDigest: Buffer.from(row.evidence_digest).toString('hex'),
    decision: row.decision,
    issuer: row.issuer,
    assuranceLevel: row.assurance_level,
    decidedAt: Math.floor(new Date(row.decided_at).getTime() / 1000),
    proofingVersion,
    updatedAt: new Date(row.updated_at).toISOString(),
  });
}

/**
 * Durable customer-owned PostgreSQL proofing decision store.
 *
 * The repository stores only DII proofing references and a digest; it does not
 * create customer identities or persist source evidence, credentials, factors,
 * sessions, tokens, or private key material. The customer applies migration
 * 0024 separately. All writes, the minimized audit event, and idempotency
 * receipt share one PostgreSQL transaction.
 */
export class PostgresDiiProofingDecisionRepository {
  constructor(pool, { assertSubjectActive } = {}) {
    if (!pool || typeof pool.connect !== 'function' || typeof pool.query !== 'function') {
      throw new TypeError('A PostgreSQL pool with connect() and query() is required.');
    }
    if (typeof assertSubjectActive !== 'function') {
      throw new TypeError('A customer-owned subject lifecycle verifier is required.');
    }
    this.pool = pool;
    this.assertSubjectActive = assertSubjectActive;
  }

  async healthCheck() {
    try {
      await this.pool.query('SELECT 1 FROM dii_proofing_decisions LIMIT 1');
      await this.pool.query('SELECT 1 FROM dii_proofing_decision_idempotency LIMIT 1');
      await this.pool.query('SELECT 1 FROM dii_proofing_decision_audit LIMIT 1');
      return true;
    } catch {
      return false;
    }
  }

  async getProofingDecision({ tenantId, subjectRef } = {}) {
    requiredText(tenantId, 'tenantId', TENANT, 128);
    requiredText(subjectRef, 'subjectRef', OPAQUE_REF, 256);
    const { rows } = await this.pool.query(
      `SELECT tenant_id,subject_ref,decision_id,evidence_ref,evidence_digest,
              decision,issuer,assurance_level,decided_at,proofing_version,updated_at
         FROM dii_proofing_decisions
        WHERE tenant_id=$1 AND subject_ref=$2`,
      [tenantId, subjectRef],
    );
    return decisionFromRow(rows[0]);
  }

  async verifyEvidenceReference({ tenantId, evidenceRef } = {}) {
    requiredText(tenantId, 'tenantId', TENANT, 128);
    requiredText(evidenceRef, 'evidenceRef', OPAQUE_REF, 256);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query(
        `SELECT tenant_id,subject_ref,decision_id,evidence_ref,evidence_digest,
                decision,issuer,assurance_level,decided_at,proofing_version,updated_at
           FROM dii_proofing_decisions
          WHERE tenant_id=$1 AND evidence_ref=$2
          FOR SHARE`,
        [tenantId, evidenceRef],
      );
      const row = rows[0];
      if (!row) {
        await client.query('COMMIT');
        return Object.freeze({ verified: false, tenantId, proofingReference: evidenceRef });
      }
      const subjectActive = await this.assertSubjectActive(Object.freeze({
        client, tenantId, subjectRef: row.subject_ref,
      }));
      const verified = subjectActive === true && row.decision === 'approved';
      const result = Object.freeze(verified ? {
        verified: true,
        tenantId,
        proofingReference: evidenceRef,
        subject: row.subject_ref,
        assuranceLevel: row.assurance_level,
        verifiedAt: new Date(row.decided_at).getTime(),
      } : {
        verified: false,
        tenantId,
        proofingReference: evidenceRef,
      });
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* preserve original failure */ }
      throw error;
    } finally {
      client.release();
    }
  }

  async bindProofingDecision(command) {
    const input = validateDecision(command);
    const requestFingerprint = fingerprint(input);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Lock order is stable: idempotency key first, then tenant-scoped subject.
      // This serializes key reuse across subjects and concurrent version updates.
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify(['dii-proofing-idempotency', input.tenantId, input.idempotencyKey])],
      );
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify(['dii-proofing-subject', input.tenantId, input.subjectRef])],
      );

      const replay = await client.query(
        `SELECT request_fingerprint,result_json
           FROM dii_proofing_decision_idempotency
          WHERE tenant_id=$1 AND idempotency_key=$2
          FOR UPDATE`,
        [input.tenantId, input.idempotencyKey],
      );
      if (replay.rows[0]) {
        if (!sameDigest(replay.rows[0].request_fingerprint, requestFingerprint)) {
          throw fail('Proofing decision idempotency key was reused with different content.',
            'DII_IDEMPOTENCY_CONFLICT');
        }
        await client.query('COMMIT');
        return Object.freeze(replay.rows[0].result_json);
      }

      const subjectActive = await this.assertSubjectActive(Object.freeze({
        client, tenantId: input.tenantId, subjectRef: input.subjectRef,
      }));
      if (subjectActive !== true) {
        throw fail('The customer-owned subject is not active for proofing.',
          'DII_SUBJECT_NOT_ACTIVE');
      }

      const current = await client.query(
        `SELECT proofing_version
           FROM dii_proofing_decisions
          WHERE tenant_id=$1 AND subject_ref=$2
          FOR UPDATE`,
        [input.tenantId, input.subjectRef],
      );
      const currentVersion = current.rows[0] ? Number(current.rows[0].proofing_version) : 0;
      if (currentVersion !== input.expectedProofingVersion) {
        throw fail('Proofing decision version does not match the current subject version.',
          'DII_PROOFING_VERSION_CONFLICT');
      }
      const nextVersion = currentVersion + 1;
      const updated = await client.query(
        `INSERT INTO dii_proofing_decisions
          (tenant_id,subject_ref,decision_id,evidence_ref,evidence_digest,decision,
           issuer,assurance_level,decided_at,proofing_version,created_at,updated_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9),$10,now(),now())
         ON CONFLICT (tenant_id,subject_ref) DO UPDATE SET
           decision_id=EXCLUDED.decision_id,evidence_ref=EXCLUDED.evidence_ref,
           evidence_digest=EXCLUDED.evidence_digest,decision=EXCLUDED.decision,
           issuer=EXCLUDED.issuer,assurance_level=EXCLUDED.assurance_level,
           decided_at=EXCLUDED.decided_at,proofing_version=EXCLUDED.proofing_version,
           updated_at=now()
         WHERE dii_proofing_decisions.proofing_version=$11
         RETURNING proofing_version`,
        [input.tenantId, input.subjectRef, input.decisionId, input.evidenceRef,
          Buffer.from(input.evidenceDigest, 'hex'), input.decision, input.issuer,
          input.assuranceLevel, input.decidedAt, nextVersion, currentVersion],
      );
      if (updated.rows.length !== 1) {
        throw fail('Proofing decision changed during the update.',
          'DII_PROOFING_VERSION_CONFLICT');
      }

      const audit = await client.query(
        `INSERT INTO dii_proofing_decision_audit
          (tenant_id,subject_ref,decision_id,evidence_digest,decision,assurance_level,proofing_version)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         RETURNING audit_event_id,occurred_at`,
        [input.tenantId, input.subjectRef, input.decisionId, Buffer.from(input.evidenceDigest, 'hex'),
          input.decision, input.assuranceLevel, nextVersion],
      );
      const result = Object.freeze({
        bound: true,
        tenantId: input.tenantId,
        subjectRef: input.subjectRef,
        decisionId: input.decisionId,
        proofingVersion: nextVersion,
        auditReceipt: Object.freeze({
          eventId: String(audit.rows[0].audit_event_id),
          occurredAt: new Date(audit.rows[0].occurred_at).toISOString(),
        }),
      });
      await client.query(
        `INSERT INTO dii_proofing_decision_idempotency
          (tenant_id,idempotency_key,request_fingerprint,result_json)
         VALUES($1,$2,$3,$4::jsonb)`,
        [input.tenantId, input.idempotencyKey, requestFingerprint, JSON.stringify(result)],
      );
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch { /* preserve the original failure */ }
      throw error;
    } finally {
      client.release();
    }
  }
}
