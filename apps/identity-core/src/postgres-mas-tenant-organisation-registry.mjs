import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const resultFromRow = row => row ? Object.freeze({
  id: row.id,
  tenantId: row.tenant_id,
  authorityId: row.mas_authority_id,
  organisationId: row.organisation_id,
  status: row.status,
  boundByIdentityId: row.bound_by_identity_id ?? null,
  evidenceRef: row.evidence_ref,
  createdAt: new Date(row.created_at).toISOString(),
  updatedAt: new Date(row.updated_at).toISOString(),
  revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
}) : null;

function validateReference({ tenantId, authorityId }) {
  for (const [name, value, max] of [
    ['tenantId', tenantId, 256], ['authorityId', authorityId, 128],
  ]) {
    if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
      throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
    }
  }
}

export class PostgresMasTenantOrganisationRegistry {
  constructor(pool, { authorityId, verifyBindingEvidence, verifyBindingEvidenceHealthCheck } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A PostgreSQL pool with query() and connect() is required.');
    }
    if (typeof authorityId !== 'string' || authorityId.length < 1 || authorityId.length > 128 || authorityId.trim() !== authorityId) {
      throw new TypeError('A configured MAS authorityId is required; no authority is inferred.');
    }
    this.pool = pool;
    this.authorityId = authorityId;
    this.verifyBindingEvidence = verifyBindingEvidence;
    this.verifyBindingEvidenceHealthCheck = verifyBindingEvidenceHealthCheck ?? verifyBindingEvidence?.healthCheck;
  }

  async evidenceVerifierReady() {
    if (typeof this.verifyBindingEvidence !== 'function' || typeof this.verifyBindingEvidenceHealthCheck !== 'function') return false;
    try {
      const ready = await this.verifyBindingEvidenceHealthCheck();
      return ready === true || ready?.status === 'ready';
    } catch { return false; }
  }

  async healthCheck() {
    try {
      const [databaseReady, verifierReady] = await Promise.all([
        this.pool.query('SELECT 1 FROM mas_tenant_organisation_bindings LIMIT 1'),
        this.evidenceVerifierReady(),
      ]);
      return Boolean(databaseReady) && verifierReady === true;
    } catch { return false; }
  }

  async resolve({ tenantId } = {}) {
    validateReference({ tenantId, authorityId: this.authorityId });
    const { rows } = await this.pool.query(
      `SELECT b.*, o.status AS organisation_status, owner.status AS owner_status
         FROM mas_tenant_organisation_bindings b
         JOIN organisations o ON o.id=b.organisation_id
         JOIN identities owner ON owner.id=o.owner_identity_id
        WHERE b.tenant_id=$1 AND b.mas_authority_id=$2
        LIMIT 1`,
      [tenantId, this.authorityId],
    );
    const row = rows[0];
    if (!row) return null;
    let evidenceValid = false;
    if (await this.evidenceVerifierReady() && row.status === 'active' &&
        row.organisation_status === 'active' && row.owner_status === 'active') {
      try {
        const evidence = await this.verifyBindingEvidence(Object.freeze({
          tenantId, authorityId: this.authorityId, organisationId: row.organisation_id,
          actorIdentityId: row.bound_by_identity_id, evidenceRef: row.evidence_ref,
          operation: 'resolve',
        }));
        evidenceValid = evidence?.verified === true && evidence.tenantId === tenantId &&
          evidence.authorityId === this.authorityId && evidence.organisationId === row.organisation_id &&
          evidence.actorIdentityId === row.bound_by_identity_id && evidence.evidenceRef === row.evidence_ref;
      } catch { evidenceValid = false; }
    }
    return Object.freeze({
      ...resultFromRow(row),
      status: evidenceValid ? 'active' : 'inactive',
    });
  }

  async bind({ tenantId, organisationId, actorIdentityId, evidenceRef } = {}) {
    validateReference({ tenantId, authorityId: this.authorityId });
    for (const [name, value, max] of [
      ['organisationId', organisationId, 256],
      ['actorIdentityId', actorIdentityId, 256],
      ['evidenceRef', evidenceRef, 512],
    ]) {
      if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
        throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
      }
    }
    if (!(await this.evidenceVerifierReady())) {
      throw fail('A healthy trusted MAS tenant-to-organisation evidence verifier is required.', 'DII_MAS_TENANT_BINDING_VERIFIER_REQUIRED');
    }
    const evidence = await this.verifyBindingEvidence(Object.freeze({
      tenantId, authorityId: this.authorityId, organisationId, actorIdentityId, evidenceRef,
    }));
    if (evidence?.verified !== true || evidence.tenantId !== tenantId ||
        evidence.authorityId !== this.authorityId || evidence.organisationId !== organisationId ||
        evidence.actorIdentityId !== actorIdentityId || evidence.evidenceRef !== evidenceRef) {
      throw fail('Tenant ownership evidence was not verified for this exact binding.', 'DII_MAS_TENANT_BINDING_EVIDENCE_REJECTED');
    }

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const organisation = await client.query(
        `SELECT o.id FROM organisations o
          JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active'
         WHERE o.id=$1 AND o.status='active' FOR SHARE OF o, owner`,
        [organisationId],
      );
      if (!organisation.rows[0]) throw fail('An active DII organisation with an active owner is required.', 'DII_ORGANISATION_NOT_ACTIVE');
      const actor = await client.query(
        `SELECT m.role FROM organisation_memberships m
          JOIN identities i ON i.id=m.identity_id AND i.status='active'
         WHERE m.organisation_id=$1 AND m.identity_id=$2 AND m.status='active'
         FOR SHARE OF m, i`,
        [organisationId, actorIdentityId],
      );
      if (!actor.rows[0] || !['owner', 'admin'].includes(actor.rows[0].role)) {
        throw fail('Only an active organisation owner or admin may establish a tenant binding.', 'DII_MAS_TENANT_BINDING_ACTOR_FORBIDDEN');
      }
      const id = 'mdi_mastenant_' + randomBytes(16).toString('hex');
      const inserted = await client.query(
        `INSERT INTO mas_tenant_organisation_bindings
          (id,tenant_id,mas_authority_id,organisation_id,bound_by_identity_id,evidence_ref)
         VALUES($1,$2,$3,$4,$5,$6)
         ON CONFLICT DO NOTHING RETURNING *`,
        [id, tenantId, this.authorityId, organisationId, actorIdentityId, evidenceRef],
      );
      if (!inserted.rows[0]) {
        const existing = await client.query(
          `SELECT * FROM mas_tenant_organisation_bindings
            WHERE tenant_id=$1 AND mas_authority_id=$2 FOR UPDATE`,
          [tenantId, this.authorityId],
        );
        const row = existing.rows[0];
        if (!row || row.status !== 'active' || row.organisation_id !== organisationId || row.evidence_ref !== evidenceRef || row.bound_by_identity_id !== actorIdentityId) {
          throw fail('A conflicting or revoked tenant binding already exists; an explicit recovery process is required.', 'DII_MAS_TENANT_BINDING_CONFLICT');
        }
        await client.query('COMMIT');
        return resultFromRow(row);
      }
      const row = inserted.rows[0];
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.tenant_organisation.bound','mas_tenant_organisation_binding',$2,$3::jsonb)`,
        [actorIdentityId, row.id, JSON.stringify({ tenantId, authorityId: this.authorityId, organisationId, evidenceRef })],
      );
      await client.query('COMMIT');
      return resultFromRow(row);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async revoke({ tenantId, actorIdentityId, reasonCode } = {}) {
    validateReference({ tenantId, authorityId: this.authorityId });
    for (const [name, value, max] of [
      ['actorIdentityId', actorIdentityId, 256],
      ['reasonCode', reasonCode, 64],
    ]) {
      if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
        throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
      }
    }
    if (!/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(reasonCode)) {
      throw new TypeError('reasonCode must use the approved lowercase reason-code format.');
    }

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const bindingResult = await client.query(
        `SELECT b.id, b.organisation_id, b.status
           FROM mas_tenant_organisation_bindings b
          WHERE b.tenant_id=$1 AND b.mas_authority_id=$2
          FOR UPDATE`,
        [tenantId, this.authorityId],
      );
      const binding = bindingResult.rows[0];
      if (!binding || binding.status !== 'active') {
        throw fail('An active MAS tenant-to-organisation binding is required for revocation.', 'DII_MAS_TENANT_BINDING_NOT_ACTIVE');
      }
      const organisation = await client.query(
        "SELECT id FROM organisations WHERE id=$1 AND status='active' FOR SHARE",
        [binding.organisation_id],
      );
      if (!organisation.rows[0]) {
        throw fail('The tenant-bound DII organisation must remain active to authorize revocation.', 'DII_ORGANISATION_NOT_ACTIVE');
      }
      const actor = await client.query(
        `SELECT m.role FROM organisation_memberships m
           JOIN identities i ON i.id=m.identity_id AND i.status='active'
          WHERE m.organisation_id=$1 AND m.identity_id=$2 AND m.status='active'
          FOR SHARE OF m, i`,
        [binding.organisation_id, actorIdentityId],
      );
      if (!actor.rows[0] || !['owner', 'admin'].includes(actor.rows[0].role)) {
        throw fail('Only an active organisation owner or admin may revoke a tenant binding.', 'DII_MAS_TENANT_BINDING_ACTOR_FORBIDDEN');
      }
      const updated = await client.query(
        `UPDATE mas_tenant_organisation_bindings
            SET status='revoked', revoked_at=now(), updated_at=now()
          WHERE id=$1 AND status='active'
          RETURNING *`,
        [binding.id],
      );
      if (!updated.rows[0]) {
        throw fail('The tenant binding changed before revocation could commit.', 'DII_MAS_TENANT_BINDING_CHANGED');
      }
      const row = updated.rows[0];
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.tenant_organisation.revoked','mas_tenant_organisation_binding',$2,$3::jsonb)`,
        [actorIdentityId, row.id, JSON.stringify({ tenantId, authorityId: this.authorityId, organisationId: binding.organisation_id, reasonCode })],
      );
      await client.query('COMMIT');
      return resultFromRow(row);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

}
