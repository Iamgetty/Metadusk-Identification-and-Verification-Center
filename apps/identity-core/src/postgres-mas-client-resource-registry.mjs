import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const bindingFromRow = (row) => row ? Object.freeze({
  id: row.id,
  tenantId: row.tenant_id,
  authorityId: row.mas_authority_id,
  clientId: row.client_id,
  organisationId: row.organisation_id,
  audience: row.audience,
  resource: row.resource,
  status: row.status,
  boundByIdentityId: row.bound_by_identity_id ?? null,
  createdAt: new Date(row.created_at).toISOString(),
  updatedAt: new Date(row.updated_at).toISOString(),
  revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
}) : null;

function validateTuple({ tenantId, authorityId, clientId, audience, resource }) {
  for (const [name, value, max] of [
    ['tenantId', tenantId, 256], ['authorityId', authorityId, 128],
    ['clientId', clientId, 256], ['audience', audience, 512], ['resource', resource, 512],
  ]) {
    if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
      throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
    }
  }
  for (const [name, value] of [['audience', audience], ['resource', resource]]) {
    let url;
    try { url = new URL(value); } catch { throw new TypeError(name + ' must be an absolute HTTPS URL.'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
      throw new TypeError(name + ' must be an absolute HTTPS URL without credentials or fragments.');
    }
  }
}

export class PostgresMasClientResourceRegistry {
  constructor(pool, { authorityId } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A PostgreSQL pool with query() and connect() is required.');
    }
    if (typeof authorityId !== 'string' || authorityId.length < 1 || authorityId.length > 128 || authorityId.trim() !== authorityId) {
      throw new TypeError('A configured MAS authorityId is required; no issuer or authority is inferred.');
    }
    this.pool = pool;
    this.authorityId = authorityId;
  }

  async healthCheck() {
    try {
      await this.pool.query('SELECT 1 FROM mas_tenant_client_resource_bindings LIMIT 1');
      return true;
    } catch { return false; }
  }

  async bind(input) {
    validateTuple({ ...input, authorityId: this.authorityId });
    const { tenantId, clientId, audience, resource, organisationId, actorIdentityId } = input;
    if (typeof organisationId !== 'string' || !organisationId.length || organisationId.length > 256) {
      throw new TypeError('A DII organisation ID is required.');
    }
    if (typeof actorIdentityId !== 'string' || !actorIdentityId.length || actorIdentityId.length > 256) {
      throw new TypeError('An authenticated DII organisation administrator is required.');
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const authority = await client.query(
        `SELECT a.client_id, a.owner_identity_id
           FROM applications a
           JOIN identities owner ON owner.id=a.owner_identity_id AND owner.status='active'
          WHERE a.client_id=$1 AND a.status='active'
          FOR SHARE OF a, owner`,
        [clientId],
      );
      if (!authority.rows[0]) throw fail('An active DII application client is required.', 'MAS_BINDING_CLIENT_INACTIVE');
      const memberships = await client.query(
        `SELECT m.identity_id, m.role FROM organisation_memberships m
          JOIN identities i ON i.id=m.identity_id AND i.status='active'
          WHERE m.organisation_id=$1 AND m.status='active'
            AND m.identity_id = ANY($2::text[])
          ORDER BY m.identity_id FOR SHARE OF m, i`,
        [organisationId, [actorIdentityId, authority.rows[0].owner_identity_id]],
      );
      const actor = memberships.rows.find(row => row.identity_id === actorIdentityId);
      const owner = memberships.rows.find(row => row.identity_id === authority.rows[0].owner_identity_id);
      if (!actor || !['owner', 'admin'].includes(actor.role)) {
        throw fail('Only an active DII organisation owner or admin may bind a MAS client.', 'MAS_BINDING_ACTOR_FORBIDDEN');
      }
      if (!owner) throw fail('The application owner must be an active member of the target organisation.', 'MAS_BINDING_CLIENT_OWNER_NOT_MEMBER');
      const organisation = await client.query(
        "SELECT id FROM organisations WHERE id=$1 AND status='active' FOR SHARE",
        [organisationId],
      );
      if (!organisation.rows[0]) throw fail('An active DII organisation is required.', 'MAS_BINDING_ORGANISATION_INACTIVE');
      const id = 'mdi_masbinding_' + randomBytes(16).toString('hex');
      const inserted = await client.query(
        `INSERT INTO mas_tenant_client_resource_bindings
          (id,tenant_id,mas_authority_id,client_id,organisation_id,audience,resource,bound_by_identity_id)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT DO NOTHING RETURNING *`,
        [id, tenantId, this.authorityId, clientId, organisationId, audience, resource, actorIdentityId],
      );
      if (!inserted.rows[0]) {
        const existing = await client.query(
          `SELECT * FROM mas_tenant_client_resource_bindings
            WHERE tenant_id=$1 AND mas_authority_id=$2 AND client_id=$3 AND audience=$4 AND resource=$5
            FOR UPDATE`,
          [tenantId, this.authorityId, clientId, audience, resource],
        );
        const row = existing.rows[0];
        if (!row || row.status !== 'active' || row.organisation_id !== organisationId) {
          throw fail('A conflicting or revoked MAS client/resource binding already exists.', 'MAS_BINDING_CONFLICT');
        }
        await client.query('COMMIT');
        return bindingFromRow(row);
      }
      const row = inserted.rows[0];
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.client_resource.bound','mas_client_resource_binding',$2,$3::jsonb)`,
        [actorIdentityId, row.id, JSON.stringify({ tenantId, authorityId: this.authorityId, clientId, organisationId, audience, resource })],
      );
      await client.query('COMMIT');
      return bindingFromRow(row);
    } catch (error) {
      await client.query('ROLLBACK');
      if (error?.code === '23505') throw fail('A conflicting MAS client/resource binding already exists.', 'MAS_BINDING_CONFLICT');
      throw error;
    } finally { client.release(); }
  }

  async resolve({ tenantId, clientId, audience, resource } = {}) {
    validateTuple({ tenantId, authorityId: this.authorityId, clientId, audience, resource });
    const { rows } = await this.pool.query(
      `SELECT b.tenant_id,b.mas_authority_id,b.client_id,b.organisation_id,b.audience,b.resource,
              b.status AS binding_status,a.status AS client_status,
              owner.status AS owner_status, membership.status AS owner_membership_status,
              o.status AS organisation_status
         FROM mas_tenant_client_resource_bindings b
         JOIN applications a ON a.client_id=b.client_id
         JOIN identities owner ON owner.id=a.owner_identity_id
         JOIN organisation_memberships membership
           ON membership.organisation_id=b.organisation_id AND membership.identity_id=a.owner_identity_id
         JOIN organisations o ON o.id=b.organisation_id
        WHERE b.tenant_id=$1 AND b.mas_authority_id=$2 AND b.client_id=$3
          AND b.audience=$4 AND b.resource=$5
        LIMIT 1`,
      [tenantId, this.authorityId, clientId, audience, resource],
    );
    const row = rows[0];
    if (!row) return null;
    const active = row.binding_status === 'active' && row.client_status === 'active' &&
      row.owner_status === 'active' && row.owner_membership_status === 'active' &&
      row.organisation_status === 'active';
    return Object.freeze({
      status: active ? 'active' : 'inactive',
      tenantId: row.tenant_id,
      authorityId: row.mas_authority_id,
      clientId: row.client_id,
      audience: row.audience,
      resource: row.resource,
      organisationId: row.organisation_id,
    });
  }

  async revoke({ tenantId, clientId, audience, resource, actorIdentityId, reasonCode } = {}) {
    validateTuple({ tenantId, authorityId: this.authorityId, clientId, audience, resource });
    if (typeof actorIdentityId !== 'string' || !actorIdentityId.length || actorIdentityId.length > 256) {
      throw new TypeError('An authenticated DII revocation actor is required.');
    }
    if (typeof reasonCode !== 'string' || !/^[a-z][a-z0-9._-]{1,63}$/.test(reasonCode)) {
      throw new TypeError('A bounded revocation reason code is required.');
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const actor = await client.query(
        `SELECT m.role FROM organisation_memberships m
          JOIN identities i ON i.id=m.identity_id AND i.status='active'
         WHERE m.organisation_id=(SELECT organisation_id FROM mas_tenant_client_resource_bindings
           WHERE tenant_id=$1 AND mas_authority_id=$2 AND client_id=$3 AND audience=$4 AND resource=$5)
           AND m.identity_id=$6 AND m.status='active' FOR SHARE OF m,i`,
        [tenantId, this.authorityId, clientId, audience, resource, actorIdentityId],
      );
      if (!actor.rows[0] || !['owner', 'admin'].includes(actor.rows[0].role)) {
        throw fail('Only an active DII organisation owner or admin may revoke a MAS client binding.', 'MAS_BINDING_ACTOR_FORBIDDEN');
      }
      const { rows } = await client.query(
        `UPDATE mas_tenant_client_resource_bindings
            SET status='revoked',revoked_at=COALESCE(revoked_at,now()),updated_at=now()
          WHERE tenant_id=$1 AND mas_authority_id=$2 AND client_id=$3 AND audience=$4 AND resource=$5 AND status='active'
          RETURNING id,organisation_id`,
        [tenantId, this.authorityId, clientId, audience, resource],
      );
      if (!rows[0]) { await client.query('COMMIT'); return false; }
      await client.query(
        `INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,metadata)
         VALUES($1,'mas.client_resource.revoked','mas_client_resource_binding',$2,$3::jsonb)`,
        [actorIdentityId, rows[0].id, JSON.stringify({ tenantId, authorityId: this.authorityId, clientId, reasonCode })],
      );
      await client.query('COMMIT');
      return true;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }
}
