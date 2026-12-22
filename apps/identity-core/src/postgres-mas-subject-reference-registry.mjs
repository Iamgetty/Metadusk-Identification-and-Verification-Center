import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const mappingFromRow = (row) => row ? Object.freeze({
  id: row.id,
  tenantId: row.tenant_id,
  authorityId: row.mas_authority_id,
  subjectRef: row.mas_subject_ref,
  identityId: row.identity_id ?? null,
  serviceIdentityId: row.service_identity_id ?? null,
  status: row.status,
  linkedByIdentityId: row.linked_by_identity_id ?? null,
  evidenceRef: row.evidence_ref ?? null,
  createdAt: new Date(row.created_at).toISOString(),
  updatedAt: new Date(row.updated_at).toISOString(),
  revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
}) : null;

function validateReference({ tenantId, authorityId, subjectRef }) {
  for (const [name, value, max] of [
    ['tenantId', tenantId, 256],
    ['authorityId', authorityId, 128],
    ['subjectRef', subjectRef, 512],
  ]) {
    if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
      throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
    }
  }
}

function validateLinkInput(input, authorityId) {
  const { identityId, serviceIdentityId, linkedByIdentityId, evidenceRef } = input;
  validateReference({ ...input, authorityId });
  if ((typeof identityId === 'string') === (typeof serviceIdentityId === 'string')) {
    throw new TypeError('Exactly one DII identityId or serviceIdentityId must be supplied.');
  }
  if (identityId !== undefined && identityId !== null && (typeof identityId !== 'string' || !identityId.length || identityId.length > 256)) {
    throw new TypeError('identityId is invalid.');
  }
  if (serviceIdentityId !== undefined && serviceIdentityId !== null && (typeof serviceIdentityId !== 'string' || !serviceIdentityId.length || serviceIdentityId.length > 256)) {
    throw new TypeError('serviceIdentityId is invalid.');
  }
  if (typeof linkedByIdentityId !== 'string' || !linkedByIdentityId.length || linkedByIdentityId.length > 256) {
    throw new TypeError('An authenticated DII linking actor is required.');
  }
  if (typeof evidenceRef !== 'string' || !evidenceRef.length || evidenceRef.length > 512) {
    throw new TypeError('A verified account-link evidence reference is required.');
  }
}

export class PostgresMasSubjectReferenceRegistry {
  constructor(pool, { authorityId, authorizeLink, authorizeRevoke,
    verifyTenantBindingEvidence, verifyTenantBindingEvidenceHealthCheck } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A PostgreSQL pool with query() and connect() is required.');
    }
    if (typeof authorityId !== 'string' || authorityId.length < 1 || authorityId.length > 128 || authorityId.trim() !== authorityId) {
      throw new TypeError('A configured MAS authorityId is required; no issuer or authority is inferred.');
    }
    this.pool = pool;
    this.authorityId = authorityId;
    this.authorizeLink = authorizeLink;
    this.authorizeRevoke = authorizeRevoke;
    this.verifyTenantBindingEvidence = verifyTenantBindingEvidence;
    this.verifyTenantBindingEvidenceHealthCheck = verifyTenantBindingEvidenceHealthCheck ?? verifyTenantBindingEvidence?.healthCheck;
  }

  async healthCheck() {
    if (typeof this.verifyTenantBindingEvidence !== 'function' ||
        typeof this.verifyTenantBindingEvidenceHealthCheck !== 'function') return false;
    try {
      const [database, verifier] = await Promise.all([
        this.pool.query('SELECT 1 FROM mas_subject_identity_links LIMIT 1'),
        this.verifyTenantBindingEvidenceHealthCheck(),
      ]);
      return Boolean(database) && (verifier === true || verifier?.status === 'ready');
    } catch {
      return false;
    }
  }

  async link(input) {
    validateLinkInput(input ?? {}, this.authorityId);
    const { tenantId, subjectRef, identityId = null, serviceIdentityId = null,
      linkedByIdentityId, evidenceRef } = input;
    if (typeof this.authorizeLink !== 'function') {
      throw fail('A trusted tenant-scoped subject-link authorization port is required.', 'DII_MAS_LINK_AUTHORIZER_REQUIRED');
    }
    const authorization = await this.authorizeLink(Object.freeze({
      tenantId, authorityId: this.authorityId, subjectRef,
      identityId, serviceIdentityId, linkedByIdentityId, evidenceRef,
    }));
    const authorizationMatches = authorization?.authorized === true &&
      authorization.tenantId === tenantId && authorization.authorityId === this.authorityId &&
      authorization.subjectRef === subjectRef && authorization.identityId === identityId &&
      authorization.serviceIdentityId === serviceIdentityId &&
      authorization.linkedByIdentityId === linkedByIdentityId &&
      authorization.evidenceRef === evidenceRef &&
      typeof authorization.organisationId === 'string' && authorization.organisationId.length > 0 &&
      authorization.principalTenantBindingVerified === true &&
      authorization.actorTenantMembershipVerified === true &&
      authorization.actorPermissionVerified === true &&
      authorization.evidenceVerified === true;
    if (!authorizationMatches) {
      throw fail('Tenant binding, actor permission, and evidence must be verified by the trusted provisioning authority.', 'DII_MAS_LINK_AUTHORIZATION_REJECTED');
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const tenantBinding = await client.query(
        `SELECT tenant_id FROM mas_tenant_organisation_bindings
          WHERE tenant_id=$1 AND mas_authority_id=$2 AND organisation_id=$3 AND status='active'
          FOR SHARE`,
        [tenantId, this.authorityId, authorization.organisationId],
      );
      if (!tenantBinding.rows[0]) throw fail('The verified MAS tenant-to-organisation binding changed before the subject link could be committed.', 'DII_MAS_TENANT_BINDING_CHANGED');
      const organisation = await client.query(
        "SELECT id FROM organisations WHERE id=$1 AND status='active' FOR SHARE",
        [authorization.organisationId],
      );
      if (!organisation.rows[0]) throw fail('The tenant-bound DII organisation must remain active.', 'DII_ORGANISATION_NOT_ACTIVE');
      const actor = await client.query(
        `SELECT i.id,m.role FROM identities i
          JOIN organisation_memberships m ON m.identity_id=i.id
         WHERE i.id=$1 AND i.status='active' AND m.organisation_id=$2 AND m.status='active'
         FOR SHARE OF i,m`,
        [linkedByIdentityId, authorization.organisationId],
      );
      if (!actor.rows[0] || !['owner', 'admin'].includes(actor.rows[0].role)) {
        throw fail('The linking actor must remain an active organisation owner or admin.', 'DII_LINK_ACTOR_NOT_AUTHORIZED');
      }
      if (identityId) {
        const principal = await client.query(
          `SELECT i.id FROM identities i
            JOIN organisation_memberships m ON m.identity_id=i.id
           WHERE i.id=$1 AND i.status='active' AND m.organisation_id=$2 AND m.status='active'
           FOR SHARE OF i,m`,
          [identityId, authorization.organisationId],
        );
        if (!principal.rows[0]) throw fail('The linked identity must remain active in the tenant-bound organisation.', 'DII_IDENTITY_NOT_ACTIVE_IN_TENANT');
      } else {
        const principal = await client.query(
          `SELECT s.id FROM service_identities s
            JOIN organisations o ON o.id=s.organisation_id
           WHERE s.id=$1 AND s.organisation_id=$2 AND s.status='active' AND o.status='active'
           FOR SHARE OF s,o`,
          [serviceIdentityId, authorization.organisationId],
        );
        if (!principal.rows[0]) throw fail('The service identity must remain active in the tenant-bound organisation.', 'DII_SERVICE_IDENTITY_NOT_ACTIVE_IN_TENANT');
      }
      const id = 'mdi_maslink_' + randomBytes(16).toString('hex');
      const inserted = await client.query(
        `INSERT INTO mas_subject_identity_links
          (id,tenant_id,mas_authority_id,mas_subject_ref,identity_id,service_identity_id,linked_by_identity_id,evidence_ref)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT DO NOTHING RETURNING *`,
        [id, tenantId, this.authorityId, subjectRef, identityId, serviceIdentityId, linkedByIdentityId, evidenceRef],
      );
      if (!inserted.rows[0]) {
        const existing = await client.query(
          'SELECT * FROM mas_subject_identity_links WHERE tenant_id=$1 AND mas_authority_id=$2 AND mas_subject_ref=$3 FOR UPDATE',
          [tenantId, this.authorityId, subjectRef],
        );
        const row = existing.rows[0];
        if (!row || row.status !== 'active' || row.identity_id !== identityId || row.service_identity_id !== serviceIdentityId) {
          throw fail('A conflicting or revoked MAS subject mapping already exists.', 'MAS_SUBJECT_LINK_CONFLICT');
        }
        await client.query('COMMIT');
        return mappingFromRow(row);
      }
      const row = inserted.rows[0];
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.subject_reference.linked','mas_subject_reference',$2,$3::jsonb)`,
        [linkedByIdentityId, row.id, JSON.stringify({ tenantId, authorityId: this.authorityId, organisationId: authorization.organisationId, principalType: identityId ? 'person' : 'service' })],
      );
      await client.query('COMMIT');
      return mappingFromRow(row);
    } catch (error) {
      await client.query('ROLLBACK');
      if (error?.code === '23505') {
        throw fail('This DII principal is already linked to another MAS subject in this tenant and authority.', 'MAS_SUBJECT_LINK_CONFLICT');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async resolve({ tenantId, subjectRef } = {}) {
    validateReference({ tenantId, authorityId: this.authorityId, subjectRef });
    const { rows } = await this.pool.query(
      `SELECT l.tenant_id,l.mas_authority_id,l.mas_subject_ref,l.identity_id,l.service_identity_id,l.status AS link_status,
              i.status AS identity_status,s.status AS service_status,o.status AS organisation_status
         FROM mas_subject_identity_links l
         LEFT JOIN identities i ON i.id=l.identity_id
         LEFT JOIN service_identities s ON s.id=l.service_identity_id
         LEFT JOIN organisations o ON o.id=s.organisation_id
        WHERE l.tenant_id=$1 AND l.mas_authority_id=$2 AND l.mas_subject_ref=$3
        LIMIT 1`,
      [tenantId, this.authorityId, subjectRef],
    );
    const row = rows[0];
    if (!row) return null;
    const status = row.link_status !== 'active' ? 'revoked'
      : row.identity_id ? row.identity_status
        : row.service_status === 'active' && row.organisation_status === 'active' ? 'active' : 'inactive';
    return Object.freeze({
      tenantId: row.tenant_id,
      subjectRef: row.mas_subject_ref,
      status: status === 'active' ? 'active' : 'inactive',
      identityId: row.identity_id ?? null,
      serviceIdentityId: row.service_identity_id ?? null,
    });
  }

  /**
   * Resolve a DII principal reference back to its MAS subject only when the
   * exact tenant/client binding and current DII principal authority are active.
   * Inactive outcomes never disclose the MAS subject reference.
   */
  async resolvePrincipalReference({ tenantId, principalType, principalRef, clientId } = {}) {
    for (const [name, value, maximum] of [
      ['tenantId', tenantId, 256], ['principalRef', principalRef, 512], ['clientId', clientId, 256],
    ]) {
      if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
        throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
      }
    }
    if (!['person', 'service', 'organisation'].includes(principalType)) {
      throw new TypeError('principalType is invalid.');
    }
    if (principalType === 'organisation') {
      return Object.freeze({ tenantId, principalType, principalRef, clientId, status: 'not_found' });
    }
    const principalColumn = principalType === 'person' ? 'l.identity_id' : 'l.service_identity_id';
    const { rows } = await this.pool.query(
      `SELECT l.mas_subject_ref,l.status AS link_status,
              i.status AS identity_status,s.status AS service_status,s.organisation_id AS service_organisation_id,
              b.organisation_id,b.status AS client_binding_status,
              tb.status AS tenant_binding_status,tb.bound_by_identity_id AS tenant_binding_actor_identity_id,
              tb.evidence_ref AS tenant_binding_evidence_ref,o.status AS organisation_status,
              organisation_owner.status AS organisation_owner_status,
              a.status AS client_status,owner.status AS owner_status,
              owner_membership.status AS owner_membership_status,
              principal_membership.status AS principal_membership_status
         FROM mas_subject_identity_links l
         LEFT JOIN identities i ON i.id=l.identity_id
         LEFT JOIN service_identities s ON s.id=l.service_identity_id
         LEFT JOIN mas_tenant_client_resource_bindings b
           ON b.tenant_id=l.tenant_id AND b.mas_authority_id=l.mas_authority_id AND b.client_id=$4
         LEFT JOIN mas_tenant_organisation_bindings tb
           ON tb.tenant_id=b.tenant_id AND tb.mas_authority_id=b.mas_authority_id
          AND tb.organisation_id=b.organisation_id
         LEFT JOIN organisations o ON o.id=b.organisation_id
         LEFT JOIN identities organisation_owner ON organisation_owner.id=o.owner_identity_id
         LEFT JOIN applications a ON a.client_id=b.client_id
         LEFT JOIN identities owner ON owner.id=a.owner_identity_id
         LEFT JOIN organisation_memberships owner_membership
           ON owner_membership.organisation_id=b.organisation_id
          AND owner_membership.identity_id=a.owner_identity_id
         LEFT JOIN organisation_memberships principal_membership
           ON principal_membership.organisation_id=b.organisation_id
          AND principal_membership.identity_id=l.identity_id
        WHERE l.tenant_id=$1 AND l.mas_authority_id=$2 AND ${principalColumn}=$3`,
      [tenantId, this.authorityId, principalRef, clientId],
    );
    if (!rows.length) return Object.freeze({ tenantId, principalType, principalRef, clientId, status: 'not_found' });
    const subjectRefs = [...new Set(rows.map(row => row.mas_subject_ref))];
    const organisationIds = [...new Set(rows.map(row => row.organisation_id).filter(Boolean))];
    if (subjectRefs.length !== 1 || organisationIds.length > 1) {
      return Object.freeze({ tenantId, principalType, principalRef, clientId, status: 'ambiguous' });
    }
    const candidates = rows.filter(row =>
      row.link_status === 'active' &&
      (principalType === 'person'
        ? row.identity_status === 'active' && row.principal_membership_status === 'active'
        : row.service_status === 'active' && row.service_organisation_id === row.organisation_id) &&
      row.client_binding_status === 'active' &&
      row.tenant_binding_status === 'active' &&
      row.organisation_status === 'active' &&
      row.organisation_owner_status === 'active' &&
      row.client_status === 'active' &&
      row.owner_status === 'active' &&
      row.owner_membership_status === 'active' &&
      typeof row.tenant_binding_actor_identity_id === 'string' &&
      typeof row.tenant_binding_evidence_ref === 'string');
    let active = false;
    if (candidates.length && typeof this.verifyTenantBindingEvidence === 'function' &&
        typeof this.verifyTenantBindingEvidenceHealthCheck === 'function') {
      try {
        const ready = await this.verifyTenantBindingEvidenceHealthCheck();
        if (ready === true || ready?.status === 'ready') {
          for (const row of candidates) {
            const evidence = await this.verifyTenantBindingEvidence(Object.freeze({
              tenantId, authorityId: this.authorityId, organisationId: row.organisation_id,
              actorIdentityId: row.tenant_binding_actor_identity_id,
              evidenceRef: row.tenant_binding_evidence_ref, operation: 'resolve',
            }));
            if (evidence?.verified === true && evidence.tenantId === tenantId &&
                evidence.authorityId === this.authorityId &&
                evidence.organisationId === row.organisation_id &&
                evidence.actorIdentityId === row.tenant_binding_actor_identity_id &&
                evidence.evidenceRef === row.tenant_binding_evidence_ref) {
              active = true;
              break;
            }
          }
        }
      } catch { active = false; }
    }
    if (!active) return Object.freeze({ tenantId, principalType, principalRef, clientId, status: 'disabled' });
    return Object.freeze({
      tenantId, principalType, principalRef, clientId,
      status: 'active', subjectRef: subjectRefs[0],
    });
  }

  async revoke({ tenantId, subjectRef, actorIdentityId, reasonCode } = {}) {
    validateReference({ tenantId, authorityId: this.authorityId, subjectRef });
    if (typeof actorIdentityId !== 'string' || !actorIdentityId.length || actorIdentityId.length > 256) {
      throw new TypeError('An authenticated DII revocation actor is required.');
    }
    if (typeof reasonCode !== 'string' || !/^[a-z][a-z0-9._-]{1,63}$/.test(reasonCode)) {
      throw new TypeError('A bounded revocation reason code is required.');
    }
    if (typeof this.authorizeRevoke !== 'function') {
      throw fail('A trusted tenant-scoped subject-link revocation authorization port is required.', 'DII_MAS_REVOKE_AUTHORIZER_REQUIRED');
    }
    const authorization = await this.authorizeRevoke(Object.freeze({
      tenantId, authorityId: this.authorityId, subjectRef, actorIdentityId, reasonCode,
    }));
    if (authorization?.authorized !== true || authorization.tenantId !== tenantId ||
        authorization.authorityId !== this.authorityId || authorization.subjectRef !== subjectRef ||
        authorization.actorIdentityId !== actorIdentityId || authorization.reasonCode !== reasonCode ||
        typeof authorization.organisationId !== 'string' || authorization.organisationId.length === 0 ||
        authorization.actorTenantMembershipVerified !== true ||
        authorization.actorPermissionVerified !== true) {
      throw fail('Tenant membership and revocation permission must be verified by the trusted authority.', 'DII_MAS_REVOKE_AUTHORIZATION_REJECTED');
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const tenantBinding = await client.query(
        `SELECT tenant_id FROM mas_tenant_organisation_bindings
          WHERE tenant_id=$1 AND mas_authority_id=$2 AND organisation_id=$3 AND status='active'
          FOR SHARE`,
        [tenantId, this.authorityId, authorization.organisationId],
      );
      if (!tenantBinding.rows[0]) throw fail('The verified MAS tenant-to-organisation binding changed before subject revocation could be committed.', 'DII_MAS_TENANT_BINDING_CHANGED');
      const actor = await client.query(
        `SELECT i.id,m.role FROM identities i
          JOIN organisation_memberships m ON m.identity_id=i.id
         WHERE i.id=$1 AND i.status='active' AND m.organisation_id=$2 AND m.status='active'
         FOR SHARE OF i,m`,
        [actorIdentityId, authorization.organisationId],
      );
      if (!actor.rows[0] || !['owner', 'admin'].includes(actor.rows[0].role)) {
        throw fail('The revocation actor must remain an active organisation owner or admin.', 'DII_LINK_ACTOR_NOT_AUTHORIZED');
      }
      const { rows } = await client.query(
        `UPDATE mas_subject_identity_links
            SET status='revoked',revoked_at=COALESCE(revoked_at,now()),updated_at=now()
          WHERE tenant_id=$1 AND mas_authority_id=$2 AND mas_subject_ref=$3 AND status='active'
          RETURNING id,identity_id,service_identity_id`,
        [tenantId, this.authorityId, subjectRef],
      );
      if (!rows[0]) { await client.query('COMMIT'); return false; }
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.subject_reference.revoked','mas_subject_reference',$2,$3::jsonb)`,
        [actorIdentityId, rows[0].id, JSON.stringify({ tenantId, authorityId: this.authorityId, organisationId: authorization.organisationId, reasonCode })],
      );
      await client.query('COMMIT');
      return true;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}
