import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { CUSTOMER_METADATA_STORE_CONTRACT_VERSION, CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION } from './customer-metadata-store.mjs';
import { validateRedirectUris } from './application-registry.mjs';
import { ALL_PERMISSIONS } from './permissions.mjs';

const digest = value => createHash('sha256').update(value).digest('hex');
const id = prefix => prefix + randomBytes(18).toString('base64url');
const safe = value => typeof value === 'string' && value.length > 0 && value.length <= 512;
const fail = (message, code) => Object.assign(new Error(message), { code });
const OIDC_SCOPES = ['openid','profile','email','offline_access'];
function validateScopes(scopes) {
  if (!Array.isArray(scopes) || scopes.length > ALL_PERMISSIONS.length || new Set(scopes).size !== scopes.length ||
      scopes.some(scope => !ALL_PERMISSIONS.includes(scope) && !OIDC_SCOPES.includes(scope))) {
    throw fail('Scopes must be unique entries from the central permission catalogue.', 'INVALID_APPLICATION_SCOPES');
  }
  return [...scopes];
}

export const CUSTOMER_POSTGRES_METADATA_SCHEMA = `
CREATE TABLE IF NOT EXISTS dii_customer_metadata_tenant_access (
  db_role name PRIMARY KEY,
  tenant_id text NOT NULL UNIQUE
);
ALTER TABLE dii_customer_metadata_tenant_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE dii_customer_metadata_tenant_access FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS dii_customer_metadata_tenant_access_self ON dii_customer_metadata_tenant_access;
CREATE POLICY dii_customer_metadata_tenant_access_self ON dii_customer_metadata_tenant_access
  USING (db_role = current_user)
  WITH CHECK (db_role = current_user);
CREATE TABLE IF NOT EXISTS dii_customer_metadata (
  tenant_id text NOT NULL,
  namespace text NOT NULL,
  record_id text NOT NULL,
  owner_id text,
  secret_hash text,
  payload jsonb NOT NULL,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, namespace, record_id)
);
CREATE INDEX IF NOT EXISTS dii_customer_metadata_owner_idx
  ON dii_customer_metadata (tenant_id, namespace, owner_id);
CREATE INDEX IF NOT EXISTS dii_customer_metadata_expiry_idx
  ON dii_customer_metadata (expires_at) WHERE expires_at IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS dii_customer_metadata_federation_audience_uq
  ON dii_customer_metadata (tenant_id, (payload->>'audience'))
  WHERE namespace='federation' AND payload->>'status'='active';
ALTER TABLE dii_customer_metadata ENABLE ROW LEVEL SECURITY;
ALTER TABLE dii_customer_metadata FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS dii_customer_metadata_tenant_policy ON dii_customer_metadata;
CREATE POLICY dii_customer_metadata_tenant_policy ON dii_customer_metadata
  USING (
    tenant_id = current_setting('app.tenant_id', true)
    AND tenant_id = (SELECT access.tenant_id FROM dii_customer_metadata_tenant_access access WHERE access.db_role = current_user)
  )
  WITH CHECK (
    tenant_id = current_setting('app.tenant_id', true)
    AND tenant_id = (SELECT access.tenant_id FROM dii_customer_metadata_tenant_access access WHERE access.db_role = current_user)
  );
`;

/**
 * Optional customer-owned PostgreSQL metadata/OAuth store.
 * Schema application is deliberately customer-controlled; this factory never
 * runs DDL or migrations. Every query is tenant-scoped.
 */
export async function createPostgresCustomerMetadataStore({ tenantId, env = process.env, pool, poolFactory } = {}) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId ?? '')) throw new TypeError('A valid customer tenant identifier is required.');
  if (!pool) {
    const connectionString = env.IDENTITY_CUSTOMER_METADATA_DATABASE_URL;
    if (typeof connectionString !== 'string' || !connectionString) throw new TypeError('IDENTITY_CUSTOMER_METADATA_DATABASE_URL is required.');
    if (typeof poolFactory === 'function') pool = await poolFactory({ connectionString, env });
    else {
      const { Pool } = await import('pg');
      const url = new URL(connectionString);
      const local = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
      pool = new Pool({ connectionString, max: 10, connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 30000, ssl: local ? false : { rejectUnauthorized: true } });
    }
  }
  if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') throw new TypeError('A customer-owned PostgreSQL pool is required.');
  const tenant = tenantId;
  let closed = false;
  const q = async (sql, values = []) => {
    if (closed) throw new Error('Customer metadata store is closed.');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
      const result = await client.query(sql, values);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  };
  const get = async (namespace, recordId) => {
    if (!safe(recordId)) return null;
    const { rows } = await q('SELECT payload, secret_hash FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace=$2 AND record_id=$3 AND (expires_at IS NULL OR expires_at>now())', [tenant, namespace, recordId]);
    if (!rows[0]) return null;
    return { ...rows[0].payload, ...(rows[0].secret_hash ? { secretHash: rows[0].secret_hash } : {}) };
  };
  const put = async (namespace, recordId, payload, { ownerId = null, secretHash = null, expiresAt = null } = {}) => {
    await q(`INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,secret_hash,payload,expires_at)
      VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)
      ON CONFLICT(tenant_id,namespace,record_id) DO UPDATE SET owner_id=EXCLUDED.owner_id,
      secret_hash=EXCLUDED.secret_hash,payload=EXCLUDED.payload,expires_at=EXCLUDED.expires_at,updated_at=now()`,
    [tenant, namespace, recordId, ownerId, secretHash, JSON.stringify(payload), expiresAt ? new Date(Number(expiresAt) * 1000) : null]);
    return payload;
  };
  const lockConsent = async (client, identityId, clientId, scopes = undefined) => {
    if (!safe(identityId) || !safe(clientId)) throw fail('A valid identity and client are required.', 'INVALID_CONSENT');
    const { rows } = await client.query(
      "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND record_id=$2 FOR UPDATE",
      [tenant, identityId + ':' + clientId],
    );
    const granted = rows[0]?.payload?.scopes;
    if (!Array.isArray(granted) || granted.length === 0 ||
        (Array.isArray(scopes) && scopes.some(scope => !granted.includes(scope)))) {
      throw fail('The client consent is missing or no longer grants the requested scopes.', 'INVALID_CONSENT');
    }
    return granted;
  };
  const list = async (namespace, ownerId) => {
    const { rows } = await q('SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace=$2 AND owner_id=$3 AND (expires_at IS NULL OR expires_at>now()) ORDER BY created_at DESC', [tenant, namespace, ownerId]);
    return rows.map(row => row.payload);
  };
  const remove = async (namespace, recordId, ownerId = null) => {
    const values = [tenant, namespace, recordId];
    const owner = ownerId === null ? '' : (values.push(ownerId), ' AND owner_id=$4');
    const { rowCount } = await q('DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace=$2 AND record_id=$3' + owner, values);
    return rowCount === 1;
  };
  const verifySecret = (actual, supplied) => {
    if (typeof actual !== 'string' || typeof supplied !== 'string') return false;
    const a = Buffer.from(actual, 'hex'), b = Buffer.from(digest(supplied), 'hex');
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const lockConsentMutation = async (client, identityId, clientId) => {
    if (!safe(identityId) || !safe(clientId)) throw fail('A valid identity and client are required.', 'INVALID_CONSENT');
    // A transaction-scoped advisory lock also covers the no-row-yet case,
    // where SELECT ... FOR UPDATE cannot serialize a first grant against revoke.
    await client.query(
      'SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array($1::text,$2::text,$3::text)::text,0))',
      [tenant, identityId, clientId],
    );
  };
  const app = {
    async create(input) {
      if (!input || typeof input.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100 ||
          !['public','confidential'].includes(input.type)) throw fail('Invalid application metadata.', 'INVALID_APPLICATION');
      const redirectUris = validateRedirectUris(input.redirectUris), scopes = validateScopes(input.scopes ?? []);
      const clientId = id('mdi_app_'), clientSecret = input.type === 'confidential' ? randomBytes(32).toString('base64url') : null;
      const record = { ...input, name: input.name.trim(), redirectUris, scopes, id: clientId, clientId, status: 'active', tokenVersion: 1, createdAt: new Date().toISOString() };
      await put('applications', clientId, record, { ownerId: input.ownerIdentityId, secretHash: clientSecret ? digest(clientSecret) : null });
      return { application: record, clientSecret };
    },
    async list(owner) { return list('applications', owner); },
    async find(clientId) { const v = await get('applications', clientId); if (v) delete v.secretHash; return v; },
    async authenticate(clientId, secret) {
      const { rows } = await q("SELECT payload,secret_hash FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='applications' AND record_id=$2 AND payload->>'status'='active' AND (expires_at IS NULL OR expires_at>now())", [tenant, clientId]);
      const row = rows[0]; if (!row || !verifySecret(row.secret_hash, secret)) return null;
      return row.payload;
    },
    async updateScopes(clientId, owner, requestedScopes) {
      const scopes = validateScopes(requestedScopes), client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='applications' AND record_id=$2 AND owner_id=$3 FOR UPDATE", [tenant, clientId, owner]);
        if (!rows[0] || rows[0].payload.status !== 'active') { await client.query('COMMIT'); return null; }
        const current = rows[0].payload;
        if (current.scopes.length === scopes.length && current.scopes.every((scope,index) => scope === scopes[index])) { await client.query('COMMIT'); return current; }
        const updated = { ...current, scopes, tokenVersion: (current.tokenVersion ?? 1) + 1, updatedAt: new Date().toISOString() };
        await client.query("UPDATE dii_customer_metadata SET payload=$4::jsonb,updated_at=now() WHERE tenant_id=$1 AND namespace='applications' AND record_id=$2 AND owner_id=$3", [tenant, clientId, owner, JSON.stringify(updated)]);
        await client.query("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND payload->>'clientId'=$2", [tenant, clientId]);
        await client.query("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace IN ('pending','authorizationCodes') AND payload->>'clientId'=$2", [tenant, clientId]);
        await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{revoked}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'clientId'=$2", [tenant, clientId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',payload->>'jti',jsonb_build_object('jti',payload->>'jti','clientId',payload->>'clientId','tokenUse','oidc_access'),to_timestamp((payload->>'accessExpiresAt')::double precision) FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'clientId'=$2 AND payload ? 'jti' ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, clientId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',record_id,jsonb_build_object('jti',record_id,'clientId',payload->>'clientId','tokenUse','oidc_access'),expires_at FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='issuedTokens' AND payload->>'clientId'=$2 AND expires_at>now() ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, clientId]);
        await client.query('COMMIT'); return updated;
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async rotate(clientId, owner) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='applications' AND record_id=$2 AND owner_id=$3 FOR UPDATE", [tenant, clientId, owner]);
        if (!rows[0] || rows[0].payload.status !== 'active' || rows[0].payload.type !== 'confidential') { await client.query('COMMIT'); return null; }
        const secret = randomBytes(32).toString('base64url'), record = { ...rows[0].payload, tokenVersion: (rows[0].payload.tokenVersion ?? 1) + 1, updatedAt: new Date().toISOString() };
        await client.query('UPDATE dii_customer_metadata SET payload=$4::jsonb,secret_hash=$5,updated_at=now() WHERE tenant_id=$1 AND namespace=$2 AND record_id=$3', [tenant,'applications',clientId,JSON.stringify(record),digest(secret)]);
        await client.query('COMMIT'); return { application: record, clientSecret: secret };
      } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
    },
    async revoke(clientId, owner) { return remove('applications', clientId, owner); },
  };
  const organisations = {
    async create(input) {
      if (typeof input?.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100 ||
          !safe(input.ownerIdentityId)) throw fail('Organisation name and owner identity are required.', 'INVALID_ORGANISATION_NAME');
      const orgId = id('mdi_org_');
      const record = { id: orgId, name: input.name.trim(), ownerIdentityId: input.ownerIdentityId, status: 'active', createdAt: new Date().toISOString() };
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload) VALUES($1,'organisations',$2,$3,$4::jsonb)",
          [tenant, orgId, input.ownerIdentityId, JSON.stringify(record)],
        );
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload) VALUES($1,'memberships',$2,$3,$4::jsonb)",
          [tenant, orgId + ':' + input.ownerIdentityId, input.ownerIdentityId,
            JSON.stringify({ organisationId: orgId, identityId: input.ownerIdentityId, role: 'owner', status: 'active' })],
        );
        await client.query('COMMIT');
        return record;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async find(orgId) { return get('organisations', orgId); },
    async listForIdentity(identity) {
      const { rows } = await q("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND payload->>'identityId'=$2 AND payload->>'status'='active'", [tenant, identity]);
      const records = [];
      for (const row of rows) { const org = await get('organisations', row.payload.organisationId); if (org) records.push(org); }
      return records;
    },
    async membership(orgId, identity) { return get('memberships', orgId + ':' + identity); },
    async members(orgId) {
      const { rows } = await q("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND payload->>'organisationId'=$2 AND payload->>'status'='active'", [tenant, orgId]);
      return rows.map(row => row.payload);
    },
    async addMember(orgId, identity, role) {
      if (!safe(orgId) || !safe(identity)) throw fail('A valid organisation and identity are required.', 'INVALID_MEMBERSHIP');
      if (!['member','admin'].includes(role)) throw fail('Invalid membership role.', 'INVALID_MEMBER_ROLE');
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await client.query(
          'SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array($1::text,$2::text,$3::text)::text,0))',
          [tenant, orgId, identity],
        );
        const orgResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='organisations' AND record_id=$2 FOR SHARE",
          [tenant, orgId],
        );
        const org = orgResult.rows[0]?.payload;
        if (!org || org.status !== 'active') { await client.query('COMMIT'); return null; }
        const key = orgId + ':' + identity;
        const priorResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2 FOR UPDATE",
          [tenant, key],
        );
        if (priorResult.rows[0]?.payload?.status === 'active') throw fail('Membership already exists.', 'MEMBERSHIP_EXISTS');
        const record = { organisationId: orgId, identityId: identity, role, status: 'active' };
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload) VALUES($1,'memberships',$2,$3,$4::jsonb) ON CONFLICT(tenant_id,namespace,record_id) DO UPDATE SET owner_id=EXCLUDED.owner_id,payload=EXCLUDED.payload,updated_at=now()",
          [tenant, key, org.ownerIdentityId, JSON.stringify(record)],
        );
        await client.query('COMMIT');
        return record;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async updateRole(orgId, identity, role) {
      if (!safe(orgId) || !safe(identity)) throw fail('A valid organisation and identity are required.', 'INVALID_MEMBERSHIP');
      if (!['member','admin'].includes(role)) throw fail('Invalid membership role.', 'INVALID_MEMBER_ROLE');
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await client.query(
          'SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array($1::text,$2::text,$3::text)::text,0))',
          [tenant, orgId, identity],
        );
        const orgResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='organisations' AND record_id=$2 FOR SHARE",
          [tenant, orgId],
        );
        const org = orgResult.rows[0]?.payload;
        if (!org || org.status !== 'active') { await client.query('COMMIT'); return null; }
        const key = orgId + ':' + identity;
        const memberResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2 FOR UPDATE",
          [tenant, key],
        );
        const prior = memberResult.rows[0]?.payload;
        if (!prior || prior.status !== 'active' || prior.role === 'owner') { await client.query('COMMIT'); return null; }
        const record = { ...prior, role };
        await client.query(
          "UPDATE dii_customer_metadata SET owner_id=$3,payload=$4::jsonb,updated_at=now() WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2",
          [tenant, key, org.ownerIdentityId, JSON.stringify(record)],
        );
        await client.query('COMMIT');
        return record;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async removeMember(orgId, identity) {
      if (!safe(orgId) || !safe(identity)) throw fail('A valid organisation and identity are required.', 'INVALID_MEMBERSHIP');
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await client.query(
          'SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array($1::text,$2::text,$3::text)::text,0))',
          [tenant, orgId, identity],
        );
        const orgResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='organisations' AND record_id=$2 FOR SHARE",
          [tenant, orgId],
        );
        const org = orgResult.rows[0]?.payload;
        if (!org) { await client.query('COMMIT'); return false; }
        const key = orgId + ':' + identity;
        const memberResult = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2 FOR UPDATE",
          [tenant, key],
        );
        const prior = memberResult.rows[0]?.payload;
        if (!prior || prior.status !== 'active') { await client.query('COMMIT'); return false; }
        if (prior.role === 'owner') throw fail('Owner membership cannot be removed.', 'OWNER_ROLE_PROTECTED');
        const result = await client.query(
          "DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2 AND payload->>'organisationId'=$3 AND payload->>'identityId'=$4",
          [tenant, key, orgId, identity],
        );
        await client.query('COMMIT');
        return result.rowCount === 1;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
  };
  const services = {
    async create(input) {
      if (typeof input?.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100) throw fail('Service identity name is invalid.', 'INVALID_SERVICE_IDENTITY_NAME');
      const scopes = validateScopes(input.scopes);
      const serviceId = id('mdi_svc_'), secret = randomBytes(32).toString('base64url');
      const record = { ...input, name: input.name.trim(), scopes, id: serviceId, status: 'active', tokenVersion: 1 };
      await put('serviceIdentities', serviceId, record, { ownerId: input.organisationId, secretHash: digest(secret) });
      return { serviceIdentity: record, clientSecret: secret };
    },
    async find(serviceId) { const v = await get('serviceIdentities', serviceId); if (v) delete v.secretHash; return v; },
    async list(orgId) { return list('serviceIdentities', orgId); },
    async updateScopes(serviceId, orgId, requestedScopes) {
      const scopes = validateScopes(requestedScopes), client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3 FOR UPDATE", [tenant, serviceId, orgId]);
        if (!rows[0] || rows[0].payload.status !== 'active') { await client.query('COMMIT'); return null; }
        const current = rows[0].payload;
        const updated = { ...current, scopes, tokenVersion: (current.tokenVersion ?? 1) + 1, updatedAt: new Date().toISOString() };
        await client.query("UPDATE dii_customer_metadata SET payload=$4::jsonb,updated_at=now() WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3", [tenant, serviceId, orgId, JSON.stringify(updated)]);
        await client.query('COMMIT'); return updated;
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async authenticate(serviceId, secret) {
      const { rows } = await q("SELECT payload,secret_hash FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND payload->>'status'='active'", [tenant, serviceId]);
      const row = rows[0]; return row && verifySecret(row.secret_hash, secret) ? row.payload : null;
    },
    async rotate(serviceId, orgId) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3 FOR UPDATE",
          [tenant, serviceId, orgId],
        );
        const record = rows[0]?.payload;
        if (!record || record.organisationId !== orgId || record.status !== 'active') {
          await client.query('COMMIT');
          return null;
        }
        const secret = randomBytes(32).toString('base64url');
        const rotated = { ...record, tokenVersion: (record.tokenVersion ?? 1) + 1, updatedAt: new Date().toISOString() };
        await client.query(
          "UPDATE dii_customer_metadata SET payload=$4::jsonb,secret_hash=$5,updated_at=now() WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3",
          [tenant, serviceId, orgId, JSON.stringify(rotated), digest(secret)],
        );
        await client.query('COMMIT');
        return { serviceIdentity: rotated, clientSecret: secret };
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async revoke(serviceId, orgId) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3 FOR UPDATE",
          [tenant, serviceId, orgId],
        );
        const record = rows[0]?.payload;
        if (!record || record.organisationId !== orgId || record.status !== 'active') {
          await client.query('COMMIT');
          return false;
        }
        const revoked = { ...record, status: 'revoked', updatedAt: new Date().toISOString() };
        await client.query(
          "UPDATE dii_customer_metadata SET payload=$4::jsonb,secret_hash=NULL,updated_at=now() WHERE tenant_id=$1 AND namespace='serviceIdentities' AND record_id=$2 AND owner_id=$3",
          [tenant, serviceId, orgId, JSON.stringify(revoked)],
        );
        await client.query('COMMIT');
        return true;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
  };
  const federation = {
    async create(input) {
      const existing = await this.findByAudience(input.audience); if (existing) throw fail('Resource audience already exists.', 'RESOURCE_AUDIENCE_EXISTS');
      if (typeof input.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100 ||
          typeof input.audience !== 'string' || !input.audience.startsWith('https://') || !Array.isArray(input.clientIds) ||
          input.clientIds.length < 1 || input.clientIds.length > 100) throw fail('Federation resource metadata is invalid.', 'INVALID_RESOURCE');
      const resourceId = id('mdi_resource_'), record = { ...input, name: input.name.trim(), scopes: validateScopes(input.scopes), id: resourceId, status: 'active', createdAt: new Date().toISOString() };
      try { await put('federation', resourceId, record, { ownerId: input.ownerIdentityId }); }
      catch (error) { if (error?.code === '23505') throw fail('Resource audience already exists.', 'RESOURCE_AUDIENCE_EXISTS'); throw error; }
      return record;
    },
    async list(owner) { return list('federation', owner); },
    async find(resourceId) { return get('federation', resourceId); },
    async findByAudience(audience) {
      const { rows } = await q("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='federation' AND payload->>'audience'=$2 AND payload->>'status'='active' LIMIT 1", [tenant, audience]);
      return rows[0]?.payload ?? null;
    },
    async revoke(resourceId, owner) {
      const record = await get('federation', resourceId); if (!record || record.ownerIdentityId !== owner) return false;
      record.status = 'revoked'; await put('federation', resourceId, record, { ownerId: owner }); return true;
    },
  };
  const oauthState = {
    contractVersion: CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION,
    async getConsent(identityId, clientId) { const v = await get('consents', identityId + ':' + clientId); return v?.scopes ?? []; },
    async saveConsent(identityId, clientId, scopes) {
      if (!safe(identityId) || !safe(clientId)) throw fail('A valid identity and client are required.', 'INVALID_CONSENT');
      const requested = validateScopes(scopes), client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        // Serialize both existing-row and first-grant cases against every other
        // grant/revoke for this tenant, identity and client.
        await lockConsentMutation(client, identityId, clientId);
        const key = identityId + ':' + clientId;
        const { rows } = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND record_id=$2 FOR UPDATE",
          [tenant, key],
        );
        const previous = rows[0]?.payload;
        const payload = {
          identityId,
          clientId,
          scopes: [...new Set([...(previous?.scopes ?? []), ...requested])],
          grantedAt: previous?.grantedAt ?? new Date().toISOString(),
        };
        await client.query(
          `INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload)
           VALUES($1,'consents',$2,$3::jsonb)
           ON CONFLICT(tenant_id,namespace,record_id) DO UPDATE
             SET payload=EXCLUDED.payload,updated_at=now()`,
          [tenant, key, JSON.stringify(payload)],
        );
        await client.query('COMMIT');
        return payload;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async createPending(key, record, expiresAt) { return put('pending', Buffer.from(key).toString('hex'), record, { ownerId: record.identityId, expiresAt }); },
    async consumePending(key, identityId) {
      const { rows } = await q("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='pending' AND record_id=$2 AND owner_id=$3 AND expires_at>now() RETURNING payload", [tenant, Buffer.from(key).toString('hex'), identityId]);
      return rows[0]?.payload ?? null;
    },
    async createAuthorizationCode(key, record) {
      if (!record || typeof record !== 'object' || !safe(record.identityId) || !safe(record.clientId) ||
          !Array.isArray(record.scopes) || !Number.isSafeInteger(record.expiresAt) || record.expiresAt <= 0) {
        throw fail('Authorization-code metadata is invalid.', 'INVALID_AUTHORIZATION_CODE');
      }
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await lockConsent(client, record.identityId, record.clientId, record.scopes);
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload,expires_at) VALUES($1,'authorizationCodes',$2,$3,$4::jsonb,to_timestamp($5))",
          [tenant, Buffer.from(key).toString('hex'), record.identityId, JSON.stringify(record), record.expiresAt],
        );
        await client.query('COMMIT');
        return record;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async getAuthorizationCodeChallenge(key, clientId, redirectUri) {
      const { rows } = await q("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='authorizationCodes' AND record_id=$2 AND payload->>'clientId'=$3 AND payload->>'redirectUri'=$4 AND expires_at>now()", [tenant, Buffer.from(key).toString('hex'), clientId, redirectUri]);
      return rows[0]?.payload?.codeChallenge ?? null;
    },
    async redeemAuthorizationCode(key, clientId, redirectUri, expectedChallenge) {
      const recordId = Buffer.from(key).toString('hex');
      const candidate = await q(
        "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='authorizationCodes' AND record_id=$2 AND payload->>'clientId'=$3 AND payload->>'redirectUri'=$4 AND payload->>'codeChallenge'=$5 AND expires_at>now()",
        [tenant, recordId, clientId, redirectUri, expectedChallenge],
      );
      const record = candidate.rows[0]?.payload;
      if (!record) return null;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        try {
          await lockConsent(client, record.identityId, record.clientId, record.scopes);
        } catch (error) {
          if (error?.code === 'INVALID_CONSENT') {
            await client.query("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='authorizationCodes' AND record_id=$2", [tenant, recordId]);
            await client.query('COMMIT');
            return null;
          }
          throw error;
        }
        const { rows } = await client.query(
          "DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='authorizationCodes' AND record_id=$2 AND payload->>'clientId'=$3 AND payload->>'redirectUri'=$4 AND payload->>'codeChallenge'=$5 AND expires_at>now() RETURNING payload",
          [tenant, recordId, clientId, redirectUri, expectedChallenge],
        );
        await client.query('COMMIT');
        return rows[0]?.payload ?? null;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async recordIssuedToken(jti, identityId, clientId, expiresAt, familyIdOrContext = null, scopes = undefined) {
      const familyId = familyIdOrContext && typeof familyIdOrContext === 'object' ? null : familyIdOrContext;
      if (!safe(jti) || !safe(identityId) || !safe(clientId) ||
          !Number.isSafeInteger(expiresAt) || expiresAt <= 0 ||
          (scopes !== undefined && (!Array.isArray(scopes) || scopes.some(scope => typeof scope !== 'string')))) {
        throw fail('Issued-token metadata is invalid.', 'INVALID_ISSUED_TOKEN');
      }
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await lockConsent(client, identityId, clientId, scopes);
        const payload = { jti, identityId, clientId, familyId };
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload,expires_at) VALUES($1,'issuedTokens',$2,$3,$4::jsonb,to_timestamp($5))",
          [tenant, jti, identityId, JSON.stringify(payload), expiresAt],
        );
        await client.query('COMMIT');
        return payload;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async isTokenRevoked(jti) { return (await get('revokedTokens', jti)) !== null; },
    async revokeToken(jti, clientId, tokenUse, expiresAt) { return put('revokedTokens', jti, { jti, clientId, tokenUse }, { expiresAt }); },
    async revokeConsent(identityId, clientId) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await lockConsentMutation(client, identityId, clientId);
        await client.query("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND record_id=$2", [tenant, identityId + ':' + clientId]);
        await client.query("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace IN ('pending','authorizationCodes') AND payload->>'identityId'=$2 AND payload->>'clientId'=$3", [tenant, identityId, clientId]);
        await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{revoked}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'identityId'=$2 AND payload->>'clientId'=$3", [tenant, identityId, clientId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',payload->>'jti',jsonb_build_object('jti',payload->>'jti','clientId',payload->>'clientId','tokenUse','oidc_access'),to_timestamp((payload->>'accessExpiresAt')::double precision) FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'identityId'=$2 AND payload->>'clientId'=$3 AND payload ? 'jti' ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, identityId, clientId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',record_id,jsonb_build_object('jti',record_id,'clientId',payload->>'clientId','tokenUse','oidc_access'),expires_at FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='issuedTokens' AND payload->>'identityId'=$2 AND payload->>'clientId'=$3 AND expires_at>now() ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, identityId, clientId]);
        await client.query('COMMIT'); return true;
      } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
    },
    async createRefreshToken(record) {
      if (!record || typeof record !== 'object' || !Buffer.isBuffer(record.tokenHash) ||
          record.tokenHash.length !== 32 || !safe(record.familyId) || !safe(record.identityId) ||
          !safe(record.clientId) || !Array.isArray(record.scopes) ||
          !Number.isSafeInteger(record.expiresAt) || record.expiresAt <= 0) {
        throw fail('Refresh-token metadata is invalid.', 'INVALID_REFRESH_TOKEN');
      }
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        await lockConsent(client, record.identityId, record.clientId, record.scopes);
        const payload = { ...record, consumed: false, revoked: false };
        await client.query(
          "INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload,expires_at) VALUES($1,'refreshTokens',$2,$3,$4::jsonb,to_timestamp($5))",
          [tenant, digest(record.tokenHash), record.identityId, JSON.stringify(payload), record.expiresAt],
        );
        await client.query('COMMIT');
        return payload;
      } catch (error) { await client.query('ROLLBACK'); throw error; }
      finally { client.release(); }
    },
    async rotateRefreshToken({ tokenHash, newTokenHash, expiresAt, now, expectedClientId, expectedClientVersion = 1, requestedScopes }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const key = digest(tokenHash), nextKey = digest(newTokenHash);
        const candidate = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND record_id=$2",
          [tenant, key],
        );
        const candidateRecord = candidate.rows[0]?.payload;
        if (!candidateRecord || candidateRecord.clientId !== expectedClientId) {
          await client.query('COMMIT');
          return { status: 'invalid' };
        }
        try {
          // Acquire the consent lock before the refresh-token row lock. Consent
          // revocation uses the same lock order, preventing issuance/revocation
          // deadlocks and ensuring a rotated family cannot outlive revoked consent.
          await lockConsent(client, candidateRecord.identityId, candidateRecord.clientId, candidateRecord.scopes);
        } catch (error) {
          if (error?.code === 'INVALID_CONSENT') {
            await client.query('COMMIT');
            return { status: 'consent_revoked' };
          }
          throw error;
        }
        const { rows } = await client.query(
          "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND record_id=$2 FOR UPDATE",
          [tenant, key],
        );
        const prior = rows[0]?.payload;
        if (!prior || prior.clientId !== expectedClientId) { await client.query('COMMIT'); return { status: 'invalid' }; }
        if ((prior.clientVersion ?? 1) !== expectedClientVersion) {
          await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{revoked}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2", [tenant, prior.familyId]);
          await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',payload->>'jti',jsonb_build_object('jti',payload->>'jti','clientId',payload->>'clientId','tokenUse','oidc_access'),to_timestamp((payload->>'accessExpiresAt')::double precision) FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2 AND payload ? 'jti' ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
          await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',record_id,jsonb_build_object('jti',record_id,'clientId',payload->>'clientId','tokenUse','oidc_access'),expires_at FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='issuedTokens' AND payload->>'familyId'=$2 AND expires_at>now() ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
          await client.query('COMMIT'); return { status: 'client_version_changed' };
        }
        if (prior.consumed || prior.revoked) {
          await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{revoked}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2", [tenant, prior.familyId]);
          await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',payload->>'jti',jsonb_build_object('jti',payload->>'jti','clientId',payload->>'clientId','tokenUse','oidc_access'),to_timestamp((payload->>'accessExpiresAt')::double precision) FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2 AND payload ? 'jti' ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
          await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',record_id,jsonb_build_object('jti',record_id,'clientId',payload->>'clientId','tokenUse','oidc_access'),expires_at FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='issuedTokens' AND payload->>'familyId'=$2 AND expires_at>now() ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
          await client.query('COMMIT'); return { status: 'replay' };
        }
        if (Number(prior.expiresAt) <= now) { await client.query('COMMIT'); return { status: 'expired' }; }
        if (Array.isArray(requestedScopes) && requestedScopes.some(scope => !prior.scopes.includes(scope))) { await client.query('COMMIT'); return { status: 'invalid_scope' }; }
        await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{consumed}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND record_id=$2", [tenant, key]);
        const rotated = { ...prior, consumed: false, revoked: false, expiresAt };
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,owner_id,payload,expires_at) VALUES($1,'refreshTokens',$2,$3,$4::jsonb,to_timestamp($5))", [tenant, nextKey, prior.identityId, JSON.stringify(rotated), expiresAt]);
        await client.query('COMMIT');
        return { status: 'rotated', familyId: prior.familyId, identityId: prior.identityId, clientId: prior.clientId, scopes: prior.scopes, authTime: prior.authTime, clientVersion: prior.clientVersion ?? 1 };
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async revokeRefreshToken(tokenHash, clientId) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const { rows } = await client.query("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND record_id=$2 FOR UPDATE", [tenant, digest(tokenHash)]);
        const prior = rows[0]?.payload;
        if (!prior || prior.clientId !== clientId) { await client.query('COMMIT'); return false; }
        await client.query("UPDATE dii_customer_metadata SET payload=jsonb_set(payload,'{revoked}','true'::jsonb),updated_at=now() WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2", [tenant, prior.familyId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',payload->>'jti',jsonb_build_object('jti',payload->>'jti','clientId',payload->>'clientId','tokenUse','oidc_access'),to_timestamp((payload->>'accessExpiresAt')::double precision) FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='refreshTokens' AND payload->>'familyId'=$2 AND payload ? 'jti' ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
        await client.query("INSERT INTO dii_customer_metadata(tenant_id,namespace,record_id,payload,expires_at) SELECT $1,'revokedTokens',record_id,jsonb_build_object('jti',record_id,'clientId',payload->>'clientId','tokenUse','oidc_access'),expires_at FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='issuedTokens' AND payload->>'familyId'=$2 AND expires_at>now() ON CONFLICT(tenant_id,namespace,record_id) DO NOTHING", [tenant, prior.familyId]);
        await client.query('COMMIT'); return true;
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async listConsents(identityId) {
      const { rows } = await q("SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND payload->>'identityId'=$2", [tenant, identityId]);
      const output = [];
      for (const row of rows) {
        const application = await get('applications', row.payload.clientId);
        if (application?.status === 'active') output.push({ clientId: row.payload.clientId, clientName: application.name, scopes: row.payload.scopes ?? [], grantedAt: row.payload.grantedAt ?? null });
      }
      return output;
    },
    async saveOidcLoginState(stateHash, record, expiresAt) { return put('oidcLoginState', stateHash, record, { ownerId: record.tenantId, expiresAt }); },
    async consumeOidcLoginState(stateHash) {
      const { rows } = await q("DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='oidcLoginState' AND record_id=$2 AND expires_at>now() RETURNING payload", [tenant, stateHash]);
      return rows[0]?.payload ?? null;
    },
    async saveOidcSession(tokenHash, record, expiresAt) { return put('oidcSessions', tokenHash, { ...record, expiresAt: Number(expiresAt) * 1000 }, { ownerId: tenant, expiresAt }); },
    async getOidcSession(tokenHash) { return get('oidcSessions', tokenHash); },
    async deleteOidcSession(tokenHash) { return remove('oidcSessions', tokenHash); },
    async saveOidcIdentity(subject, record) { return put('oidcIdentities', subject, record); },
    async getOidcIdentity(subject) { return get('oidcIdentities', subject); },
    async deleteOidcIdentity(subject) { return remove('oidcIdentities', subject); },
  };
  return Object.freeze({
    contractVersion: CUSTOMER_METADATA_STORE_CONTRACT_VERSION,
    applications: Object.freeze(app), organisations: Object.freeze(organisations),
    serviceIdentities: Object.freeze(services), federation: Object.freeze(federation),
    oauthState: Object.freeze(oauthState),
    async cleanupExpired() {
      const result = await q('DELETE FROM dii_customer_metadata WHERE tenant_id=$1 AND expires_at IS NOT NULL AND expires_at<=now()', [tenant]);
      return result.rowCount ?? 0;
    },
    async healthCheck() {
      try {
        const result = await q('SELECT tenant_id FROM dii_customer_metadata_tenant_access WHERE db_role=current_user');
        return result.rows[0]?.tenant_id === tenant;
      } catch { return false; }
    },
    async close() { if (closed) return; closed = true; if (typeof pool.end === 'function') await pool.end(); },
  });
}
