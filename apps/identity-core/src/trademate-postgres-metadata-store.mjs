import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createTradeMatePostgresTlsOptions } from './trademate-postgres-tls.mjs';
import { Pool } from 'pg';
import { ALL_PERMISSIONS } from './permissions.mjs';
import {
  CUSTOMER_METADATA_STORE_CONTRACT_VERSION,
  CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION,
} from './customer-metadata-store.mjs';

const hash = value => createHash('sha256').update(value, 'utf8').digest('hex');
const nowSeconds = () => Math.floor(Date.now() / 1000);
const nowIso = () => new Date().toISOString();
const safe = ({ secretHash, ...record }) => structuredClone(record);
const fail = (message, code) => Object.assign(new Error(message), { code });

function id(prefix) { return prefix + randomBytes(16).toString('hex'); }
function secret() { return randomBytes(32).toString('base64url'); }
function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  const left = Buffer.from(a, 'hex'), right = Buffer.from(b, 'hex');
  return timingSafeEqual(left, right);
}
function digestHex(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    if (value.byteLength !== 32) throw new TypeError('OAuth state keys must be exactly 32 bytes.');
    return Buffer.from(value).toString('hex');
  }
  if (typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value)) return value.toLowerCase();
  throw new TypeError('OAuth state keys must be 32-byte digests.');
}
function mapUniqueViolation(error, code, message) {
  if (error?.code === '23505') throw fail(message, code);
  throw error;
}

export async function createCustomerMetadataStore({ tenantId, env = process.env, PoolClass = Pool } = {}) {
  if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('A valid customer tenant identifier is required.');
  }
  const connectionString = env.TRADEMATE_IDENTITY_DATABASE_URL;
  const caPath = env.TRADEMATE_IDENTITY_PGSSLROOTCERT;
  const sslServername = env.TRADEMATE_IDENTITY_PGSSL_SERVERNAME;
  if (sslServername !== undefined && (typeof sslServername !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(sslServername))) {
    throw new TypeError('TRADEMATE_IDENTITY_PGSSL_SERVERNAME must be a DNS hostname.');
  }
  if (typeof connectionString !== 'string' || !connectionString.startsWith('postgres')) {
    throw new Error('TRADEMATE_IDENTITY_DATABASE_URL must be a PostgreSQL connection URL.');
  }
  if (env.TRADEMATE_IDENTITY_PGSSLMODE !== 'verify-full' || typeof caPath !== 'string' || !caPath.startsWith('/')) {
    throw new Error('TradeMate Identity metadata access requires TLS verify-full and an absolute customer CA certificate path.');
  }
  const ca = await readFile(caPath, 'utf8');
  if (!ca.includes('-----BEGIN CERTIFICATE-----')) throw new Error('TradeMate Identity database CA certificate is invalid.');
  const pool = new PoolClass({
    connectionString, ssl: createTradeMatePostgresTlsOptions({ ca, servername: sslServername }), max: 4,
    connectionTimeoutMillis: 5000, idleTimeoutMillis: 10000, allowExitOnIdle: true,
    application_name: 'metadusk-identity-customer-metadata',
    onConnect: async client => { await client.query('SET ROLE trademate_identity'); },
  });
  const q = (sql, values = []) => pool.query(sql, [tenantId, ...values]);
  const one = async (type, recordId) => {
    const result = await q(
      'SELECT payload, secret_hash FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type=$2 AND record_id=$3',
      [type, recordId],
    );
    return result.rows[0] ?? null;
  };
  const insert = async (type, record, { ownerId = null, lookupValue = null, secretHash = null } = {}) => {
    await q(
      `INSERT INTO trademate_private.customer_identity_metadata
       (tenant_id,record_type,record_id,owner_id,lookup_value,status,payload,secret_hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
      [type, record.id, ownerId, lookupValue, record.status, JSON.stringify(record), secretHash],
    );
    return record;
  };
  const update = async (type, recordId, record, { secretHash, lookupValue } = {}) => {
    const result = await q(
      `UPDATE trademate_private.customer_identity_metadata SET owner_id=$4,lookup_value=$5,status=$6,
       payload=$7::jsonb,secret_hash=$8,updated_at=clock_timestamp()
       WHERE tenant_id=$1 AND record_type=$2 AND record_id=$3`,
      [type, recordId, record.ownerIdentityId ?? record.organisationId ?? null,
       lookupValue ?? null, record.status, JSON.stringify(record), secretHash ?? null],
    );
    return result.rowCount === 1;
  };

  const applications = {
    async create(input) {
      if (typeof input?.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100) throw fail('Application name must contain 2 to 100 characters.', 'INVALID_APPLICATION_NAME');
      if (!['public', 'confidential'].includes(input.type)) throw fail('Application type must be public or confidential.', 'INVALID_APPLICATION_TYPE');
      if (!Array.isArray(input.redirectUris) || input.redirectUris.length < 1 || input.redirectUris.length > 20) throw fail('Provide 1 to 20 redirect URIs.', 'INVALID_REDIRECT_URIS');
      const redirectUris = input.redirectUris.map(value => {
        let uri; try { uri = new URL(value); } catch { throw fail('Invalid redirect URI.', 'INVALID_REDIRECT_URIS'); }
        const local = ['localhost', '127.0.0.1', '[::1]'].includes(uri.hostname);
        if ((!local && uri.protocol !== 'https:') || (local && !['http:', 'https:'].includes(uri.protocol)) || uri.username || uri.password || uri.hash || uri.href !== value) throw fail('Redirect URIs must be HTTPS (localhost may use HTTP), without credentials or fragments.', 'INVALID_REDIRECT_URIS');
        return uri.href;
      });
      if (new Set(redirectUris).size !== redirectUris.length) throw fail('Duplicate redirect URIs are not allowed.', 'INVALID_REDIRECT_URIS');
      const allowedScopes = new Set([...ALL_PERMISSIONS, 'openid', 'profile', 'email']);
      if (!Array.isArray(input.scopes ?? []) || (input.scopes ?? []).length > ALL_PERMISSIONS.length || new Set(input.scopes ?? []).size !== (input.scopes ?? []).length || (input.scopes ?? []).some(scope => !allowedScopes.has(scope))) throw fail('Application scopes must be unique permissions from the central catalogue.', 'INVALID_APPLICATION_SCOPES');
      const clientId = id('mdi_app_'), clientSecret = input.type === 'confidential' ? secret() : null, timestamp = nowIso();
      const record = { id: clientId, clientId, ownerIdentityId: input.ownerIdentityId, name: input.name.trim(), type: input.type, redirectUris, scopes: [...(input.scopes ?? [])], status: 'active', createdAt: timestamp, updatedAt: timestamp };
      await insert('application', record, { ownerId: record.ownerIdentityId, secretHash: clientSecret ? hash(clientSecret) : null });
      return { application: record, clientSecret };
    },
    async list(owner) {
      const result = await q("SELECT payload FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='application' AND owner_id=$2 ORDER BY created_at", [owner]);
      return result.rows.map(row => row.payload);
    },
    async find(clientId) { const row = await one('application', clientId); return row ? safe(row.payload) : null; },
    async authenticate(clientId, clientSecret) {
      const row = await one('application', clientId);
      if (typeof clientSecret !== 'string' || !row || row.payload.status !== 'active' || row.payload.type !== 'confidential' || !safeEqualHex(hash(clientSecret), row.secret_hash)) return null;
      return safe(row.payload);
    },
    async rotate(clientId, owner) {
      const row = await one('application', clientId);
      if (!row || row.payload.ownerIdentityId !== owner || row.payload.type !== 'confidential' || row.payload.status !== 'active') return null;
      const clientSecret = secret(), record = { ...row.payload, updatedAt: nowIso() };
      const changed = await q("UPDATE trademate_private.customer_identity_metadata SET secret_hash=$4,payload=$5::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='application' AND record_id=$2 AND owner_id=$3 AND status='active'", [clientId, owner, hash(clientSecret), JSON.stringify(record)]);
      return changed.rowCount === 1 ? { application: safe(record), clientSecret } : null;
    },
    async revoke(clientId, owner) {
      const row = await one('application', clientId);
      if (!row || row.payload.ownerIdentityId !== owner) return false;
      const record = { ...row.payload, status: 'revoked', updatedAt: nowIso() };
      await q("UPDATE trademate_private.customer_identity_metadata SET status='revoked',payload=$4::jsonb,secret_hash=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='application' AND record_id=$2 AND owner_id=$3", [clientId, owner, JSON.stringify(record)]);
      return true;
    },
  };

  const organisations = {
    async create({ name, ownerIdentityId }) {
      if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 120) throw fail('Organisation name must contain 2 to 120 characters.', 'INVALID_ORGANISATION_NAME');
      const orgId = id('mdi_org_'), timestamp = nowIso();
      const record = { id: orgId, name: name.trim(), status: 'active', createdAt: timestamp, updatedAt: timestamp };
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("INSERT INTO trademate_private.customer_identity_metadata (tenant_id,record_type,record_id,owner_id,status,payload) VALUES ($1,'organisation',$2,$3,'active',$4::jsonb)", [tenantId, orgId, ownerIdentityId, JSON.stringify(record)]);
        await client.query("INSERT INTO trademate_private.customer_identity_metadata (tenant_id,record_type,record_id,owner_id,status,payload) VALUES ($1,'membership',$2,$3,'active',$4::jsonb)", [tenantId, orgId + ':' + ownerIdentityId, ownerIdentityId, JSON.stringify({ identityId: ownerIdentityId, role: 'owner', status: 'active', joinedAt: timestamp, organisationId: orgId })]);
        await client.query('COMMIT');
        return record;
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async find(orgId) { const row = await one('organisation', orgId); return row ? safe(row.payload) : null; },
    async listForIdentity(identityId) {
      const result = await q("SELECT o.payload FROM trademate_private.customer_identity_metadata o JOIN trademate_private.customer_identity_metadata m ON m.tenant_id=o.tenant_id AND m.record_type='membership' AND m.owner_id=$2 AND m.status='active' AND m.payload->>'organisationId'=o.record_id WHERE o.tenant_id=$1 AND o.record_type='organisation' AND o.status='active'", [identityId]);
      return result.rows.map(row => row.payload);
    },
    async membership(orgId, identityId) {
      const result = await q("SELECT payload FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='membership' AND record_id=$2", [orgId + ':' + identityId]);
      return result.rows[0]?.payload ?? null;
    },
    async members(orgId) {
      const exists = await one('organisation', orgId); if (!exists) return null;
      const result = await q("SELECT payload FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='membership' AND left(record_id,length($2))=$2 ORDER BY created_at", [orgId + ':']);
      return result.rows.map(row => row.payload);
    },
    async addMember(orgId, identityId, role) {
      const org = await one('organisation', orgId); if (!org) return null;
      const record = { identityId, role, status: 'active', joinedAt: nowIso(), organisationId: orgId };
      try { await q("INSERT INTO trademate_private.customer_identity_metadata (tenant_id,record_type,record_id,owner_id,status,payload) VALUES ($1,'membership',$2,$3,'active',$4::jsonb)", [orgId + ':' + identityId, identityId, JSON.stringify(record)]); }
      catch (error) { if (error.code === '23505') throw fail('Identity is already a member.', 'MEMBERSHIP_EXISTS'); throw error; }
      return record;
    },
    async updateRole(orgId, identityId, role) {
      const membership = await this.membership(orgId, identityId); if (!membership) return null;
      if (membership.role === 'owner') throw fail('Owner role cannot be reassigned here.', 'OWNER_ROLE_PROTECTED');
      const record = { ...membership, role };
      await q("UPDATE trademate_private.customer_identity_metadata SET payload=$3::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='membership' AND record_id=$2 AND status='active'", [orgId + ':' + identityId, JSON.stringify(record)]);
      return record;
    },
    async removeMember(orgId, identityId) {
      const membership = await this.membership(orgId, identityId); if (!membership) return false;
      if (membership.role === 'owner') throw fail('Organisation owner cannot be removed.', 'OWNER_ROLE_PROTECTED');
      const result = await q("DELETE FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='membership' AND record_id=$2 AND payload->>'role' <> 'owner'", [orgId + ':' + identityId]);
      return result.rowCount === 1;
    },
  };

  const serviceIdentities = {
    async create({ organisationId, name, scopes }) {
      if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) throw fail('Service identity name must contain 2 to 100 characters.', 'INVALID_SERVICE_IDENTITY_NAME');
      if (!Array.isArray(scopes) || scopes.length < 1 || scopes.length > 20 || new Set(scopes).size !== scopes.length || scopes.some(scope => typeof scope !== 'string' || scope.length > 80)) throw fail('Provide 1 to 20 unique scopes.', 'INVALID_SERVICE_SCOPES');
      const serviceId = id('mdi_svc_'), clientSecret = secret(), timestamp = nowIso();
      const record = { id: serviceId, organisationId, name: name.trim(), scopes: [...scopes], status: 'active', createdAt: timestamp, updatedAt: timestamp };
      await insert('service_identity', record, { ownerId: organisationId, secretHash: hash(clientSecret) });
      return { serviceIdentity: record, clientSecret };
    },
    async find(serviceId) { const row = await one('service_identity', serviceId); return row ? safe(row.payload) : null; },
    async authenticate(serviceId, clientSecret) {
      const row = await one('service_identity', serviceId);
      if (typeof clientSecret !== 'string' || !row || row.payload.status !== 'active' || !safeEqualHex(hash(clientSecret), row.secret_hash)) return null;
      return safe(row.payload);
    },
    async rotate(serviceId, organisationId) {
      const row = await one('service_identity', serviceId);
      if (!row || row.payload.organisationId !== organisationId || row.payload.status !== 'active') return null;
      const clientSecret = secret(), record = { ...row.payload, updatedAt: nowIso() };
      const changed = await q("UPDATE trademate_private.customer_identity_metadata SET secret_hash=$4,payload=$5::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='service_identity' AND record_id=$2 AND owner_id=$3 AND status='active'", [serviceId, organisationId, hash(clientSecret), JSON.stringify(record)]);
      return changed.rowCount === 1 ? { serviceIdentity: safe(record), clientSecret } : null;
    },
    async revoke(serviceId, organisationId) {
      const row = await one('service_identity', serviceId);
      if (!row || row.payload.organisationId !== organisationId) return false;
      const record = { ...row.payload, status: 'revoked', updatedAt: nowIso() };
      await q("UPDATE trademate_private.customer_identity_metadata SET status='revoked',payload=$4::jsonb,secret_hash=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='service_identity' AND record_id=$2 AND owner_id=$3", [serviceId, organisationId, JSON.stringify(record)]);
      return true;
    },
  };

  const federation = {
    async create({ ownerIdentityId, name, audience, clientIds, scopes }) {
      if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) throw fail('Resource-server name must contain 2 to 100 characters.', 'INVALID_RESOURCE_NAME');
      let uri; try { uri = new URL(audience); } catch { throw fail('Resource audience must be a canonical HTTPS origin.', 'INVALID_RESOURCE_AUDIENCE'); }
      if (uri.protocol !== 'https:' || uri.username || uri.password || uri.search || uri.hash || uri.pathname !== '/' || uri.href !== audience) throw fail('Resource audience must be a canonical HTTPS origin.', 'INVALID_RESOURCE_AUDIENCE');
      if (!Array.isArray(clientIds) || clientIds.length < 1 || clientIds.length > 20 || new Set(clientIds).size !== clientIds.length || clientIds.some(value => typeof value !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(value))) throw fail('One to 20 unique application client IDs are required.', 'INVALID_RESOURCE_CLIENTS');
      if (!Array.isArray(scopes) || scopes.length < 1 || scopes.length > 50 || new Set(scopes).size !== scopes.length || scopes.some(scope => typeof scope !== 'string' || !/^[a-z][a-z0-9:_-]{0,79}$/.test(scope))) throw fail('One to 50 unique, valid resource scopes are required.', 'INVALID_RESOURCE_SCOPES');
      const resourceId = id('mdi_res_'), timestamp = nowIso();
      const record = { id: resourceId, ownerIdentityId, name: name.trim(), audience, clientIds: [...clientIds], scopes: [...scopes], status: 'active', createdAt: timestamp, updatedAt: timestamp };
      try { await insert('federation', record, { ownerId: ownerIdentityId, lookupValue: audience }); }
      catch (error) { mapUniqueViolation(error, 'RESOURCE_AUDIENCE_EXISTS', 'An active resource server already owns this audience.'); }
      return record;
    },
    async list(owner) {
      const result = await q("SELECT payload FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='federation' AND owner_id=$2 ORDER BY created_at", [owner]);
      return result.rows.map(row => row.payload);
    },
    async find(resourceId) { const row = await one('federation', resourceId); return row ? row.payload : null; },
    async findByAudience(audience) {
      const result = await q("SELECT payload FROM trademate_private.customer_identity_metadata WHERE tenant_id=$1 AND record_type='federation' AND lookup_value=$2 AND status='active' LIMIT 1", [audience]);
      return result.rows[0]?.payload ?? null;
    },
    async revoke(resourceId, owner) {
      const row = await one('federation', resourceId); if (!row || row.payload.ownerIdentityId !== owner) return false;
      const record = { ...row.payload, status: 'revoked', updatedAt: nowIso() };
      await q("UPDATE trademate_private.customer_identity_metadata SET status='revoked',payload=$4::jsonb,updated_at=clock_timestamp() WHERE tenant_id=$1 AND record_type='federation' AND record_id=$2 AND owner_id=$3", [resourceId, owner, JSON.stringify(record)]);
      return true;
    },
  };

  const oauthState = {
    contractVersion: CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION,
    async getConsent(identityId, clientId) {
      const result = await q('SELECT scopes FROM trademate_private.customer_identity_oauth_consents WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3', [identityId, clientId]);
      return result.rows[0]?.scopes ?? [];
    },
    async saveConsent(identityId, clientId, scopes) {
      await q(`INSERT INTO trademate_private.customer_identity_oauth_consents (tenant_id,identity_id,client_id,scopes)
       VALUES ($1,$2,$3,$4::jsonb) ON CONFLICT (tenant_id,identity_id,client_id) DO UPDATE
       SET scopes=(SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb) FROM jsonb_array_elements(customer_identity_oauth_consents.scopes || EXCLUDED.scopes)),updated_at=clock_timestamp()`,
      [identityId, clientId, JSON.stringify(scopes)]);
    },
    async createPending(stateHash, payload, expiresAt) {
      const now = nowSeconds();
      for (const table of [
        'customer_identity_oauth_pending',
        'customer_identity_oauth_codes',
        'customer_identity_oauth_revoked',
        'customer_identity_oauth_issued',
      ]) {
        await q(
          `DELETE FROM trademate_private.${table} AS expired
           USING (
             SELECT ctid
               FROM trademate_private.${table}
              WHERE tenant_id=$1 AND expires_at <= $2
              ORDER BY expires_at
              LIMIT 100
           ) AS batch
           WHERE expired.ctid=batch.ctid`,
          [now],
        );
      }
      await q('INSERT INTO trademate_private.customer_identity_oauth_pending (tenant_id,state_hash,identity_id,expires_at,payload) VALUES ($1,$2,$3,$4,$5::jsonb)',
        [digestHex(stateHash), payload.identityId, expiresAt, JSON.stringify(payload)]);
    },
    async consumePending(stateHash, identityId) {
      const result = await q(`DELETE FROM trademate_private.customer_identity_oauth_pending
       WHERE tenant_id=$1 AND state_hash=$2 AND identity_id=$3 AND expires_at>$4 RETURNING payload`,
      [digestHex(stateHash), identityId, nowSeconds()]);
      return result.rows[0]?.payload ?? null;
    },
    async createAuthorizationCode(codeHash, payload) {
      const now = nowSeconds();
      await q(
        `DELETE FROM trademate_private.customer_identity_oauth_codes AS expired
         USING (
           SELECT ctid FROM trademate_private.customer_identity_oauth_codes
            WHERE tenant_id=$1 AND expires_at <= $2
            ORDER BY expires_at LIMIT 100
         ) AS batch
         WHERE expired.ctid=batch.ctid`,
        [now],
      );
      await q('INSERT INTO trademate_private.customer_identity_oauth_codes (tenant_id,code_hash,identity_id,client_id,redirect_uri,expires_at,payload) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)',
        [digestHex(codeHash), payload.identityId, payload.clientId, payload.redirectUri, payload.expiresAt, JSON.stringify(payload)]);
    },
    async getAuthorizationCodeChallenge(codeHash, clientId, redirectUri) {
      const result = await q(`SELECT payload->>'codeChallenge' AS challenge FROM trademate_private.customer_identity_oauth_codes
       WHERE tenant_id=$1 AND code_hash=$2 AND client_id=$3 AND redirect_uri=$4 AND expires_at>$5`,
      [digestHex(codeHash), clientId, redirectUri, nowSeconds()]);
      return result.rows[0]?.challenge ?? null;
    },
    async redeemAuthorizationCode(codeHash, clientId, redirectUri, expectedChallenge) {
      if (typeof expectedChallenge !== 'string') return null;
      const result = await q(`DELETE FROM trademate_private.customer_identity_oauth_codes
       WHERE tenant_id=$1 AND code_hash=$2 AND client_id=$3 AND redirect_uri=$4 AND expires_at>$5
       AND payload->>'codeChallenge'=$6 RETURNING payload`,
      [digestHex(codeHash), clientId, redirectUri, nowSeconds(), expectedChallenge]);
      return result.rows[0]?.payload ?? null;
    },
    async recordIssuedToken(jti, identityId, clientId, expiresAt) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const consent = await client.query('SELECT scopes FROM trademate_private.customer_identity_oauth_consents WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3 FOR UPDATE', [tenantId, identityId, clientId]);
        if (!consent.rowCount) throw fail('Cannot issue a token after customer consent has been revoked.', 'CONSENT_REVOKED');
        await client.query('INSERT INTO trademate_private.customer_identity_oauth_issued (tenant_id,jti,identity_id,client_id,expires_at) VALUES ($1,$2,$3,$4,$5)', [tenantId, jti, identityId, clientId, expiresAt]);
        await client.query('COMMIT');
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
    async isTokenRevoked(jti) {
      const result = await q('SELECT 1 FROM trademate_private.customer_identity_oauth_revoked WHERE tenant_id=$1 AND jti=$2 AND expires_at>$3', [jti, nowSeconds()]);
      return result.rowCount === 1;
    },
    async revokeToken(jti, clientId, tokenType, expiresAt) {
      await q(`INSERT INTO trademate_private.customer_identity_oauth_revoked (tenant_id,jti,client_id,token_type,expires_at)
       VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,jti) DO UPDATE SET expires_at=GREATEST(customer_identity_oauth_revoked.expires_at,EXCLUDED.expires_at)`,
      [jti, clientId, tokenType, expiresAt]);
    },
    async revokeConsent(identityId, clientId) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT 1 FROM trademate_private.customer_identity_oauth_consents WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3 FOR UPDATE', [tenantId, identityId, clientId]);
        const deleted = await client.query('DELETE FROM trademate_private.customer_identity_oauth_consents WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3', [tenantId, identityId, clientId]);
        await client.query(`INSERT INTO trademate_private.customer_identity_oauth_revoked (tenant_id,jti,client_id,token_type,expires_at)
          SELECT tenant_id,jti,client_id,'oidc_access',expires_at FROM trademate_private.customer_identity_oauth_issued
          WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3 AND expires_at>$4
          ON CONFLICT (tenant_id,jti) DO UPDATE SET expires_at=GREATEST(customer_identity_oauth_revoked.expires_at,EXCLUDED.expires_at)`,
        [tenantId, identityId, clientId, nowSeconds()]);
        await client.query('DELETE FROM trademate_private.customer_identity_oauth_pending WHERE tenant_id=$1 AND identity_id=$2 AND payload->>\'clientId\'=$3', [tenantId, identityId, clientId]);
        await client.query('DELETE FROM trademate_private.customer_identity_oauth_codes WHERE tenant_id=$1 AND identity_id=$2 AND client_id=$3', [tenantId, identityId, clientId]);
        await client.query('COMMIT');
        return deleted.rowCount > 0;
      } catch (error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
    },
  };

  const healthCheck = async () => {
    const requiredTables = [
      'customer_identity_metadata',
      'customer_identity_oauth_consents',
      'customer_identity_oauth_pending',
      'customer_identity_oauth_codes',
      'customer_identity_oauth_issued',
      'customer_identity_oauth_revoked',
    ];
    const tableNames = requiredTables.map(name => "'" + name + "'").join(',');
    try {
      const result = await q(`
        SELECT
          $1::text IS NOT NULL
          AND current_user = 'trademate_identity'
          AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles runtime
            JOIN pg_catalog.pg_database db ON db.datname = current_database()
            WHERE runtime.rolname = current_user
              AND NOT runtime.rolsuper AND NOT runtime.rolbypassrls
              AND NOT runtime.rolcreatedb AND NOT runtime.rolcreaterole
              AND runtime.oid <> db.datdba
          )
          AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles login
            WHERE login.rolname = session_user
              AND NOT login.rolsuper AND NOT login.rolbypassrls
              AND NOT login.rolcreatedb AND NOT login.rolcreaterole
          )
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_database db
            JOIN pg_catalog.pg_roles owner ON owner.oid = db.datdba
            WHERE db.datname = current_database() AND owner.rolname = session_user
          )
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles broad
            WHERE broad.rolname IN ('pg_read_all_data','pg_write_all_data')
              AND (pg_catalog.pg_has_role(current_user,broad.oid,'MEMBER')
                OR pg_catalog.pg_has_role(session_user,broad.oid,'MEMBER'))
          )
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_namespace schema
            JOIN pg_catalog.pg_roles owner ON owner.oid = schema.nspowner
            WHERE schema.nspname IN ('public','trademate_private')
              AND owner.rolname IN (current_user,session_user)
          )
          AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class object
            JOIN pg_catalog.pg_namespace schema ON schema.oid = object.relnamespace
            JOIN pg_catalog.pg_roles owner ON owner.oid = object.relowner
            WHERE schema.nspname IN ('public','trademate_private')
              AND owner.rolname IN (current_user,session_user)
              AND object.relkind IN ('r','p','S','v','m','f')
          )
          AND NOT pg_catalog.has_table_privilege(current_user,'public.users','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.user_credentials','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.user_auth_security','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.user_sessions','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.auth_login_challenges','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.users','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.user_credentials','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.user_auth_security','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.user_sessions','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.auth_login_challenges','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'trademate_private.customer_identity_rate_limits','SELECT')
          AND NOT pg_catalog.has_table_privilege(session_user,'trademate_private.customer_identity_rate_limits','SELECT')
          AND pg_catalog.has_table_privilege(current_user,'trademate_private.customer_identity_tenant_access','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'trademate_private.customer_identity_tenant_access','INSERT')
          AND NOT pg_catalog.has_table_privilege(current_user,'trademate_private.customer_identity_tenant_access','UPDATE')
          AND NOT pg_catalog.has_table_privilege(current_user,'trademate_private.customer_identity_tenant_access','DELETE')
          AND NOT pg_catalog.has_table_privilege(session_user,'trademate_private.customer_identity_tenant_access','INSERT')
          AND NOT pg_catalog.has_table_privilege(session_user,'trademate_private.customer_identity_tenant_access','UPDATE')
          AND NOT pg_catalog.has_table_privilege(session_user,'trademate_private.customer_identity_tenant_access','DELETE')
          AND pg_catalog.has_table_privilege(current_user,'public.schema_migrations','SELECT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.schema_migrations','INSERT')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.schema_migrations','UPDATE')
          AND NOT pg_catalog.has_table_privilege(current_user,'public.schema_migrations','DELETE')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.schema_migrations','INSERT')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.schema_migrations','UPDATE')
          AND NOT pg_catalog.has_table_privilege(session_user,'public.schema_migrations','DELETE')
          AND NOT pg_catalog.has_schema_privilege(current_user,'public','CREATE')
          AND NOT pg_catalog.has_schema_privilege(session_user,'public','CREATE')
          AND NOT pg_catalog.has_schema_privilege(current_user,'trademate_private','CREATE')
          AND NOT pg_catalog.has_schema_privilege(session_user,'trademate_private','CREATE')
          AND (
            SELECT access.tenant_id
            FROM trademate_private.customer_identity_tenant_access access
            WHERE access.db_role = current_user
          ) = $1
          AND (
            SELECT count(*)::int
            FROM pg_catalog.pg_class object
            JOIN pg_catalog.pg_namespace schema ON schema.oid = object.relnamespace
            WHERE schema.nspname = 'trademate_private'
              AND object.relname = ANY(ARRAY[${tableNames}]::text[])
              AND object.relkind IN ('r','p')
              AND object.relrowsecurity
          ) = 6
          AND (
            SELECT count(DISTINCT policy.polrelid)::int
            FROM pg_catalog.pg_policy policy
            JOIN pg_catalog.pg_class object ON object.oid = policy.polrelid
            JOIN pg_catalog.pg_namespace schema ON schema.oid = object.relnamespace
            WHERE schema.nspname = 'trademate_private'
              AND object.relname = ANY(ARRAY[${tableNames}]::text[])
              AND policy.polname = 'customer_identity_tenant_isolation'
              AND policy.polcmd = '*'
              AND (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) = ANY(policy.polroles)
          ) = 6
          AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_class access
            JOIN pg_catalog.pg_namespace schema ON schema.oid = access.relnamespace
            WHERE schema.nspname = 'trademate_private'
              AND access.relname = 'customer_identity_tenant_access'
              AND access.relrowsecurity
          )
          AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_policy policy
            JOIN pg_catalog.pg_class access ON access.oid = policy.polrelid
            JOIN pg_catalog.pg_namespace schema ON schema.oid = access.relnamespace
            WHERE schema.nspname = 'trademate_private'
              AND access.relname = 'customer_identity_tenant_access'
              AND policy.polname = 'customer_identity_tenant_access_self'
          )
          AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_stat_ssl ssl
            WHERE ssl.pid = pg_catalog.pg_backend_pid() AND ssl.ssl IS TRUE
          )
          AND EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE migration_name = '063_customer_identity_authentication_adapter.sql'
          )
          AND EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE migration_name = '064_customer_identity_distributed_rate_limit.sql'
          )
          AND EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE migration_name = '065_customer_identity_metadata_oauth_state.sql'
          )
          AND EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE migration_name = '066_customer_identity_rate_limit_contract.sql'
          )
          AND EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE migration_name = '067_customer_identity_tenant_rls.sql'
              AND checksum = '6eb2ba8ecfd1f3fd41ad23f28c1b33b09c8a8402c805814efe5a9b3dcf0e6528'
          ) AS available
      `);
      return result.rowCount === 1 && result.rows[0].available === true;
    } catch {
      return false;
    }
  };

  return {
    contractVersion: CUSTOMER_METADATA_STORE_CONTRACT_VERSION,
    applications, organisations, serviceIdentities, federation, oauthState,
    healthCheck,
    close: () => pool.end(),
  };
}

export default createCustomerMetadataStore;
