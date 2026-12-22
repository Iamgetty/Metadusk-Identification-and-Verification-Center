import { createPublicKey, verify as verifyEd25519 } from 'node:crypto';

const TENANT_BINDING_PURPOSE = 'mas-tenant-organisation-binding';
const SUBJECT_LINK_PURPOSE = 'mas-subject-link';
const REQUIRED_TABLES = [
  'mas_auth.dii_tenant_organisation_bindings',
  'mas_auth.dii_subject_link_evidence',
  'mas_auth.dii_evidence_signing_keys',
];
const PRIVATE_TABLES = [
  'mas_auth.dii_evidence_kms_key_bindings',
  'mas_auth.dii_evidence_kms_key_binding_admin_events',
];
const ALL_REQUIRED_TABLES = [...REQUIRED_TABLES, ...PRIVATE_TABLES];

function boundedString(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
  return value;
}

function canonicalJson(value) {
  return JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))));
}

function canonicalTimestamp(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function decodeSignature(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value)) return null;
  try {
    const bytes = Buffer.from(value, 'base64url');
    return bytes.length === 64 && bytes.toString('base64url') === value ? bytes : null;
  } catch { return null; }
}

function exactPayload(actual, expected) {
  if (!actual || typeof actual !== 'object' || Array.isArray(actual)) return false;
  const actualKeys = Object.keys(actual).sort();
  const expectedKeys = Object.keys(expected).sort();
  return actualKeys.length === expectedKeys.length &&
    actualKeys.every((key, index) => key === expectedKeys[index]) &&
    expectedKeys.every(key => actual[key] === expected[key]);
}

function publicKey(value) {
  try {
    const key = value?.type === 'public' && value?.asymmetricKeyType === 'ed25519'
      ? value : createPublicKey(value);
    return key.type === 'public' && key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch { return null; }
}

function requiredEnvironment(env) {
  const databaseUrl = boundedString(env.IDENTITY_MAS_EVIDENCE_DATABASE_URL,
    'IDENTITY_MAS_EVIDENCE_DATABASE_URL', 2048);
  let parsed;
  try { parsed = new URL(databaseUrl); } catch { throw new TypeError('MAS evidence database URL is invalid.'); }
  if (!['postgres:', 'postgresql:'].includes(parsed.protocol) || !parsed.hostname ||
      !parsed.username || !parsed.password || !parsed.pathname || parsed.pathname === '/' ||
      ['sslmode', 'ssl', 'sslcert', 'sslkey', 'sslrootcert'].some(key => parsed.searchParams.has(key))) {
    throw new TypeError('MAS evidence database URL must be a clean PostgreSQL URL without TLS overrides.');
  }
  const ca = boundedString(env.IDENTITY_MAS_EVIDENCE_DATABASE_CA,
    'IDENTITY_MAS_EVIDENCE_DATABASE_CA', 32768);
  const clientCert = boundedString(env.IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT,
    'IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT', 32768);
  const clientKey = boundedString(env.IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY,
    'IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY', 32768);
  if (!ca.includes('BEGIN CERTIFICATE') || !clientCert.includes('BEGIN CERTIFICATE') ||
      !clientKey.includes('PRIVATE KEY')) throw new TypeError('MAS evidence database TLS material is invalid.');
  return { databaseUrl, ca, clientCert, clientKey };
}

function mapEvidence(row) {
  if (!row) return null;
  return {
    keyId: row.key_id, payload: row.payload, signature: row.signature,
    status: row.status, revokedAt: row.revoked_at,
  };
}

/**
 * DII-owned, read-only verifier for MAS evidence. It connects to the separate
 * MAS database using a dedicated TLS client identity and verifies that the
 * database role cannot write. It never issues, revokes or mutates MAS evidence.
 */
export async function createDiiMasSubjectTrustProvider({
  env = process.env,
  PoolClass,
  clock = () => new Date(),
} = {}) {
  if (!env || typeof env !== 'object') throw new TypeError('DII MAS evidence environment is required.');
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
  const tls = requiredEnvironment(env);
  if (!PoolClass) {
    const pg = await import('pg');
    PoolClass = pg.Pool ?? pg.default?.Pool;
  }
  if (typeof PoolClass !== 'function') throw new TypeError('A PostgreSQL Pool implementation is required.');

  const pool = new PoolClass({
    connectionString: tls.databaseUrl,
    ssl: { ca: tls.ca, cert: tls.clientCert, key: tls.clientKey, rejectUnauthorized: true },
    max: 4,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 10000,
    maxUses: 10000,
    application_name: 'metadusk-dii-mas-evidence-verifier',
    options: '-c default_transaction_read_only=on -c statement_timeout=5000 -c idle_in_transaction_session_timeout=5000',
  });

  async function readOnlyQuery(sql, values = []) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN READ ONLY');
      const result = await client.query(sql, values);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch {}
      throw error;
    } finally {
      client.release();
    }
  }

  async function findActiveTenantBindingEvidence(input) {
    const tenantId = boundedString(input?.tenantId, 'tenantId', 256);
    const authorityId = boundedString(input?.authorityId, 'authorityId', 128);
    const evidenceRef = boundedString(input?.evidenceRef, 'evidenceRef', 512);
    const result = await readOnlyQuery(
      `SELECT key_id,payload,signature,status,revoked_at
       FROM mas_auth.dii_tenant_organisation_bindings
       WHERE tenant_id=$1 AND authority_id=$2 AND evidence_ref=$3
         AND status='active' AND revoked_at IS NULL`,
      [tenantId, authorityId, evidenceRef],
    );
    if (result.rowCount > 1) throw new Error('MAS tenant evidence uniqueness invariant failed.');
    return mapEvidence(result.rows[0]);
  }

  async function findActiveSubjectLinkEvidence(input) {
    const tenantId = boundedString(input?.tenantId, 'tenantId', 256);
    const authorityId = boundedString(input?.authorityId, 'authorityId', 128);
    const subjectRef = boundedString(input?.subjectRef, 'subjectRef', 512);
    const evidenceRef = boundedString(input?.evidenceRef, 'evidenceRef', 512);
    const result = await readOnlyQuery(
      `SELECT key_id,payload,signature,status,revoked_at
       FROM mas_auth.dii_subject_link_evidence
       WHERE tenant_id=$1 AND authority_id=$2 AND subject_ref=$3 AND evidence_ref=$4
         AND status='active' AND revoked_at IS NULL`,
      [tenantId, authorityId, subjectRef, evidenceRef],
    );
    if (result.rowCount > 1) throw new Error('MAS subject evidence uniqueness invariant failed.');
    return mapEvidence(result.rows[0]);
  }

  async function resolvePublicKey(input) {
    const keyId = boundedString(input?.keyId, 'keyId', 256);
    const serviceIdentity = boundedString(input?.serviceIdentity, 'serviceIdentity', 32);
    const tenantId = boundedString(input?.tenantId, 'tenantId', 256);
    const authorityId = boundedString(input?.authorityId, 'authorityId', 128);
    const purpose = boundedString(input?.purpose, 'purpose', 128);
    const now = clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    const result = await readOnlyQuery(
      `SELECT key_id,status,algorithm,service_identity,tenant_id,authority_id,purpose,
              public_key_spki_pem
       FROM mas_auth.dii_evidence_signing_keys
       WHERE key_id=$1 AND service_identity=$2 AND tenant_id=$3 AND authority_id=$4
         AND purpose=$5 AND status IN ('active','retired') AND revoked_at IS NULL
         AND not_before <= $6 AND (not_after IS NULL OR not_after > $6)`,
      [keyId,serviceIdentity,tenantId,authorityId,purpose,now.toISOString()],
    );
    if (result.rowCount > 1) throw new Error('MAS evidence key uniqueness invariant failed.');
    const row = result.rows[0];
    return row ? {
      keyId: row.key_id, status: row.status, algorithm: row.algorithm,
      serviceIdentity: row.service_identity, tenantId: row.tenant_id,
      authorityId: row.authority_id, purpose: row.purpose, publicKey: row.public_key_spki_pem,
    } : null;
  }

  async function healthCheck() {
    try {
      const tables = await readOnlyQuery(
        `SELECT to_regclass($1) IS NOT NULL AS tenant_ready,
                to_regclass($2) IS NOT NULL AS subject_ready,
                to_regclass($3) IS NOT NULL AS keys_ready,
                to_regclass($4) IS NOT NULL AS private_bindings_ready,
                to_regclass($5) IS NOT NULL AS private_events_ready,
                current_setting('default_transaction_read_only') AS default_read_only,
                has_schema_privilege(current_user,'mas_auth','USAGE') AS schema_usage,
                has_schema_privilege(current_user,'mas_auth','CREATE') AS schema_create,
                has_database_privilege(current_user,current_database(),'CREATE') AS database_create,
                NOT EXISTS (SELECT 1 FROM pg_namespace n
                  WHERE n.nspname NOT IN ('pg_catalog','information_schema')
                    AND has_schema_privilege(current_user,n.oid,'CREATE')) AS no_schema_create`,
        ALL_REQUIRED_TABLES,
      );
      const row = tables.rows?.[0];
      if (!row || row.tenant_ready !== true || row.subject_ready !== true ||
          row.keys_ready !== true || row.private_bindings_ready !== true || row.private_events_ready !== true ||
          row.default_read_only !== 'on' ||
          row.schema_usage !== true || row.schema_create !== false || row.database_create !== false ||
          row.no_schema_create !== true) return false;
      const privileges = await readOnlyQuery(
        `SELECT
          has_table_privilege(current_user,$1,'SELECT') AS tenant_select,
          has_table_privilege(current_user,$1,'INSERT') AS tenant_insert,
          has_table_privilege(current_user,$1,'UPDATE') AS tenant_update,
          has_table_privilege(current_user,$1,'DELETE') AS tenant_delete,
          has_table_privilege(current_user,$1,'TRUNCATE') AS tenant_truncate,
          has_table_privilege(current_user,$1,'TRIGGER') AS tenant_trigger,
          has_table_privilege(current_user,$1,'REFERENCES') AS tenant_references,
          has_table_privilege(current_user,$2,'SELECT') AS subject_select,
          has_table_privilege(current_user,$2,'INSERT') AS subject_insert,
          has_table_privilege(current_user,$2,'UPDATE') AS subject_update,
          has_table_privilege(current_user,$2,'DELETE') AS subject_delete,
          has_table_privilege(current_user,$2,'TRUNCATE') AS subject_truncate,
          has_table_privilege(current_user,$2,'TRIGGER') AS subject_trigger,
          has_table_privilege(current_user,$2,'REFERENCES') AS subject_references,
          has_table_privilege(current_user,$3,'SELECT') AS keys_select,
          has_table_privilege(current_user,$3,'INSERT') AS keys_insert,
          has_table_privilege(current_user,$3,'UPDATE') AS keys_update,
          has_table_privilege(current_user,$3,'DELETE') AS keys_delete,
          has_table_privilege(current_user,$3,'TRUNCATE') AS keys_truncate,
          has_table_privilege(current_user,$3,'TRIGGER') AS keys_trigger,
          has_table_privilege(current_user,$3,'REFERENCES') AS keys_references,
          has_table_privilege(current_user,$4,'SELECT') AS private_bindings_select,
          has_table_privilege(current_user,$4,'INSERT') AS private_bindings_insert,
          has_table_privilege(current_user,$4,'UPDATE') AS private_bindings_update,
          has_table_privilege(current_user,$4,'DELETE') AS private_bindings_delete,
          has_table_privilege(current_user,$4,'TRUNCATE') AS private_bindings_truncate,
          has_table_privilege(current_user,$4,'TRIGGER') AS private_bindings_trigger,
          has_table_privilege(current_user,$4,'REFERENCES') AS private_bindings_references,
          has_table_privilege(current_user,$5,'SELECT') AS private_events_select,
          has_table_privilege(current_user,$5,'INSERT') AS private_events_insert,
          has_table_privilege(current_user,$5,'UPDATE') AS private_events_update,
          has_table_privilege(current_user,$5,'DELETE') AS private_events_delete,
          has_table_privilege(current_user,$5,'TRUNCATE') AS private_events_truncate,
          has_table_privilege(current_user,$5,'TRIGGER') AS private_events_trigger,
          has_table_privilege(current_user,$5,'REFERENCES') AS private_events_references`,
        ALL_REQUIRED_TABLES,
      );
      const access = privileges.rows?.[0];
      if (!access || access.tenant_select !== true || access.subject_select !== true ||
          access.keys_select !== true ||
          ['tenant_insert','tenant_update','tenant_delete','subject_insert','subject_update','subject_delete',
            'keys_insert','keys_update','keys_delete','tenant_truncate','subject_truncate','keys_truncate',
            'tenant_trigger','subject_trigger','keys_trigger','tenant_references','subject_references','keys_references',
            'private_bindings_select','private_bindings_insert','private_bindings_update','private_bindings_delete',
            'private_bindings_truncate','private_bindings_trigger','private_bindings_references',
            'private_events_select','private_events_insert','private_events_update','private_events_delete',
            'private_events_truncate','private_events_trigger','private_events_references'].some(key => access[key] !== false)) return false;
      const role = await readOnlyQuery(
        `SELECT rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication
         FROM pg_roles WHERE rolname=current_user`,
      );
      const roleFlags = role.rows?.[0];
      if (!roleFlags || Object.values(roleFlags).some(value => value !== false)) return false;
      const transaction = await readOnlyQuery(
        `SELECT current_setting('transaction_read_only') AS transaction_read_only`,
      );
      return transaction.rows?.[0]?.transaction_read_only === 'on';
    } catch {
      return false;
    }
  }

  async function verifySignedEvidence(record, expected, purpose) {
    if (!record || record.status !== 'active' || record.revokedAt != null ||
        !canonicalTimestamp(record.payload?.issuedAt)) return false;
    const now = clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime()) ||
        Date.parse(record.payload.issuedAt) > now.getTime() + 60_000) return false;
    if (record.payload.expiresAt !== undefined &&
        (!canonicalTimestamp(record.payload.expiresAt) || Date.parse(record.payload.expiresAt) <= now.getTime())) return false;
    if (!exactPayload(record.payload, expected)) return false;
    const signature = decodeSignature(record.signature);
    if (!signature) return false;
    const keyId = boundedString(record.keyId, 'keyId', 256);
    let trusted;
    try {
      trusted = await resolvePublicKey({
        keyId, serviceIdentity: 'mas', tenantId: expected.tenantId,
        authorityId: expected.authorityId, purpose,
      });
    } catch { return false; }
    if (!trusted || !['active','retired'].includes(trusted.status) || trusted.keyId !== keyId ||
        trusted.algorithm !== 'Ed25519' || trusted.serviceIdentity !== 'mas' ||
        trusted.tenantId !== expected.tenantId || trusted.authorityId !== expected.authorityId ||
        trusted.purpose !== purpose) return false;
    const key = publicKey(trusted.publicKey);
    if (!key) return false;
    try {
      return verifyEd25519(null, Buffer.from(canonicalJson(expected),'utf8'), key, signature);
    } catch { return false; }
  }

  async function verifyTenantBindingEvidence(input) {
    try {
      const tenantId = boundedString(input?.tenantId,'tenantId',256);
      const authorityId = boundedString(input?.authorityId,'authorityId',128);
      const organisationId = boundedString(input?.organisationId,'organisationId',256);
      const actorIdentityId = boundedString(input?.actorIdentityId,'actorIdentityId',256);
      const evidenceRef = boundedString(input?.evidenceRef,'evidenceRef',512);
      if (input.operation !== 'resolve') return { verified: false };
      const record = await findActiveTenantBindingEvidence({tenantId,authorityId,evidenceRef});
      const expected = {
        contractVersion:'1',type:'mas.tenant-organisation-binding',
        tenantId,authorityId,organisationId,actorIdentityId,evidenceRef,
        issuedAt:record?.payload?.issuedAt,
        ...(record?.payload?.expiresAt === undefined ? {} : {expiresAt:record.payload.expiresAt}),
      };
      const verified = await verifySignedEvidence(record,expected,TENANT_BINDING_PURPOSE);
      return verified ? Object.freeze({
        verified:true,tenantId,authorityId,organisationId,actorIdentityId,evidenceRef,
      }) : Object.freeze({verified:false});
    } catch { return Object.freeze({verified:false}); }
  }

  async function verifyMasSubjectLink(input) {
    try {
      const tenantId = boundedString(input?.tenantId,'tenantId',256);
      const authorityId = boundedString(input?.authorityId,'authorityId',128);
      const subjectRef = boundedString(input?.subjectRef,'subjectRef',512);
      const actorIdentityId = boundedString(input?.actorIdentityId,'actorIdentityId',256);
      const evidenceRef = boundedString(input?.evidenceRef,'evidenceRef',512);
      const organisationId = boundedString(input?.organisationId,'organisationId',256);
      const identityId = input.identityId === undefined ? undefined : boundedString(input.identityId,'identityId',256);
      const serviceIdentityId = input.serviceIdentityId === undefined ? undefined : boundedString(input.serviceIdentityId,'serviceIdentityId',256);
      if ((identityId === undefined) === (serviceIdentityId === undefined)) return {verified:false};
      const record = await findActiveSubjectLinkEvidence({tenantId,authorityId,subjectRef,evidenceRef});
      const expected = {
        contractVersion:'1',type:'mas.subject-link',tenantId,authorityId,subjectRef,
        ...(identityId === undefined ? {} : {identityId}),
        ...(serviceIdentityId === undefined ? {} : {serviceIdentityId}),
        actorIdentityId,evidenceRef,organisationId,issuedAt:record?.payload?.issuedAt,
        ...(record?.payload?.expiresAt === undefined ? {} : {expiresAt:record.payload.expiresAt}),
      };
      const verified = await verifySignedEvidence(record,expected,SUBJECT_LINK_PURPOSE);
      return verified ? Object.freeze({
        verified:true,tenantId,authorityId,subjectRef,
        ...(identityId === undefined ? {} : {identityId}),
        ...(serviceIdentityId === undefined ? {} : {serviceIdentityId}),
        actorIdentityId,evidenceRef,organisationId,
      }) : Object.freeze({verified:false});
    } catch { return Object.freeze({verified:false}); }
  }

  const evidenceVerifier = Object.freeze({ verifyMasSubjectLink, healthCheck });
  return Object.freeze({
    verifyTenantBindingEvidence,
    verifyTenantBindingEvidenceHealthCheck: healthCheck,
    evidenceVerifier,
    healthCheck,
    close: async () => pool.end(),
  });
}
