import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync, symlinkSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPostgresPersistence, PostgresIdentityRepository, PostgresSessionService, PostgresMaintenanceService } from '../src/postgres-persistence.mjs';

test('PostgreSQL identity repository uses parameterized inserts and maps persisted identity fields', async () => {
  const calls=[];
  const pool={query:async(sql,values)=>{calls.push({sql,values});return{rows:[{
    id:'mdi_test',email_normalized:'person@example.test',display_name:'Person',
    password_hash:'scrypt$hash',status:'active',
    created_at:new Date('2026-01-01T00:00:00Z'),updated_at:new Date('2026-01-01T00:00:00Z'),
  }]};}};
  const repository=new PostgresIdentityRepository(pool);
  const record=await repository.create({email:'person@example.test',displayName:'Person',passwordHash:'scrypt$hash'});
  assert.equal(record.email,'person@example.test');
  assert.equal(record.passwordHash,'scrypt$hash');
  assert.match(calls[0].sql,/VALUES\(\$1,\$2,\$2,\$3,\$4\)/);
  assert.deepEqual(calls[0].values.slice(1),['person@example.test','Person','scrypt$hash']);
});

test('PostgreSQL identity repository maps unique email conflicts to stable domain error', async () => {
  const pool={query:async()=>{throw Object.assign(new Error('duplicate'),{code:'23505'});}};
  const repository=new PostgresIdentityRepository(pool);
  await assert.rejects(repository.create({email:'taken@example.test',displayName:'Taken',passwordHash:'hash'}),{code:'IDENTITY_EXISTS'});
});

test('PostgreSQL session service persists only a SHA-256 token digest and returns opaque bearer token once', async () => {
  const calls=[];
  const client={query:async(sql,values)=>{calls.push({sql,values});if(sql.includes('SELECT id FROM identities'))return{rows:[{id:'mdi_identity'}]};return{rowCount:1,rows:[]};},release(){}};
  const pool={query:async()=>({rows:[]}),connect:async()=>client};
  const sessions=new PostgresSessionService(pool,{ttlSeconds:600,now:()=>Date.parse('2026-01-01T00:00:00Z')});
  const created=await sessions.create('mdi_identity');
  const insert=calls.find(call=>call.sql.includes('INSERT INTO identity_sessions'));
  assert.equal(created.token.length,43);
  assert.equal(insert.values[0].length,32);
  assert.deepEqual(insert.values[0],createHash('sha256').update(created.token,'utf8').digest());
  assert.equal(insert.values[1],'mdi_identity');
  assert.equal(created.expiresAt,'2026-01-01T00:10:00.000Z');
  assert.doesNotMatch(insert.sql,/token\s*\)/i);
  assert.ok(calls.some(call=>call.sql.includes('FOR SHARE')));
  assert.ok(calls.some(call=>call.sql==='COMMIT'));
});

test('PostgreSQL session lookup rejects malformed tokens and maps active session rows', async () => {
  const calls=[];
  const pool={query:async(sql,values)=>{calls.push({sql,values});return{rows:[{
    identity_id:'mdi_identity',created_at:new Date('2026-01-01T00:00:00Z'),
    last_seen_at:new Date('2026-01-01T00:05:00Z'),expires_at:new Date('2026-01-01T01:00:00Z'),
  }]};}};
  const sessions=new PostgresSessionService(pool);
  assert.equal(await sessions.get('short'),null);
  assert.equal(calls.length,0);
  const session=await sessions.get('A'.repeat(43));
  assert.equal(session.identityId,'mdi_identity');
  assert.equal(session.authTime,'2026-01-01T00:00:00.000Z');
  assert.equal(session.lastSeenAt,'2026-01-01T00:05:00.000Z');
  assert.match(calls[0].sql,/s\.revoked_at IS NULL AND s\.expires_at>now\(\)/);
});

test('PostgreSQL session revocation is idempotent and identity-wide revocation returns count', async () => {
  const calls=[];
  const pool={query:async(sql,values)=>{calls.push({sql,values});return{rowCount:sql.includes('identity_id=$1')?3:1,rows:[]};}};
  const sessions=new PostgresSessionService(pool);
  assert.equal(await sessions.revoke('B'.repeat(43)),true);
  assert.equal(await sessions.revokeAllForIdentity('mdi_identity'),3);
  assert.match(calls[0].sql,/revoked_at=now\(\)/);
});


test('PostgreSQL expired-state maintenance uses bounded batches and one transaction', async () => {
  const calls = [];
  const client = {
    async query(sql, values) {
      calls.push({ sql, values });
      return sql.startsWith('WITH doomed') ? { rowCount: 2 } : { rowCount: 0, rows: [] };
    },
    release() {},
  };
  const pool = { connect: async () => client };
  const now = new Date('2026-12-01T00:00:00.000Z');
  const maintenance = new PostgresMaintenanceService(pool, { now: () => now });
  const result = await maintenance.pruneExpiredState({ batchSize: 25 });
  assert.deepEqual(result, {
    identitySessions: 2,
    pendingConsents: 2,
    authorizationCodes: 2,
    issuedTokens: 2,
    refreshTokens: 2,
    oauthRevocations: 2,
    federationRevocations: 2,
    accountSecurityRateLimits: 2,
  });
  assert.equal(calls[0].sql, 'BEGIN');
  assert.equal(calls[1].sql, 'SELECT pg_advisory_xact_lock($1)');
  const deletes = calls.filter(call => call.sql.startsWith('WITH doomed'));
  assert.equal(deletes.length, 8);
  for (const call of deletes) {
    assert.match(call.sql, /FOR UPDATE SKIP LOCKED/);
    assert.match(call.sql, /LIMIT \$2/);
    assert.deepEqual(call.values, [now, 25]);
  }
  assert.equal(calls.at(-1).sql, 'COMMIT');
});

test('PostgreSQL expired-state maintenance validates its batch and clock', async () => {
  const maintenance = new PostgresMaintenanceService({ connect: async () => { throw new Error('must not connect'); } });
  await assert.rejects(maintenance.pruneExpiredState({ batchSize: 0 }), /between 1 and 5000/);
  const invalidClock = new PostgresMaintenanceService({ connect: async () => { throw new Error('must not connect'); } }, { now: () => new Date('invalid') });
  await assert.rejects(invalidClock.pruneExpiredState(), /invalid date/);
});

import { postgresTlsConfiguration } from '../src/postgres-persistence.mjs';

test('PostgreSQL TLS may be disabled only for the explicit isolated DII staging service', () => {
  const internal = 'postgresql://dii_staging:secret@identity-db:5432/metadusk_identity';
  assert.equal(postgresTlsConfiguration(internal, { NODE_ENV: 'staging', IDENTITY_POSTGRES_SSL: 'false' }), false);
  assert.deepEqual(postgresTlsConfiguration(internal, { NODE_ENV: 'production', IDENTITY_POSTGRES_SSL: 'false' }), { rejectUnauthorized: true });
  const customerDatabase = 'postgresql://customer:secret@db.example.com:5432/identity';
  assert.deepEqual(postgresTlsConfiguration(customerDatabase, { NODE_ENV: 'staging', IDENTITY_POSTGRES_SSL: 'false' }), { rejectUnauthorized: true });
  assert.equal(postgresTlsConfiguration('postgresql://user:pass@127.0.0.1:5432/db', { NODE_ENV: 'production' }), false);
  const proxiedTls = postgresTlsConfiguration(customerDatabase, {
    IDENTITY_POSTGRES_SSL_SERVERNAME: 'customer-db.cluster.example.com',
  });
  assert.equal(proxiedTls.rejectUnauthorized, true);
  assert.equal(proxiedTls.servername, 'customer-db.cluster.example.com');
  assert.equal(typeof proxiedTls.checkServerIdentity, 'function');
  assert.throws(() => postgresTlsConfiguration(customerDatabase, {
    IDENTITY_POSTGRES_SSL_SERVERNAME: 'invalid..hostname',
  }), /valid DNS hostname/);
});

test('first-party production PostgreSQL pool rejects connection-string SSL overrides before driver parsing', () => {
  const options = ['sslmode=disable','sslmode=require','sslrootcert=%2Ftmp%2Fca.pem',
    'sslcert=%2Ftmp%2Fclient.pem','sslkey=%2Ftmp%2Fclient.key','sslpassword=secret'];
  for (const option of options) {
    assert.throws(
      () => postgresTlsConfiguration('postgresql://customer:secret@db.customer.example:5432/identity?' + option, {
        NODE_ENV: 'production',
        IDENTITY_RUNTIME_PROFILE: 'first-party-production',
      }),
      /must not contain/,
      option,
    );
  }
  assert.deepEqual(postgresTlsConfiguration('postgresql://customer:secret@db.customer.example:5432/identity', {
    NODE_ENV: 'production',
    IDENTITY_RUNTIME_PROFILE: 'first-party-production',
  }), { rejectUnauthorized: true });
});

test('customer PostgreSQL TLS supports an explicit PEM CA and rejects malformed CA configuration', () => {
  const connection = 'postgresql://customer:secret@db.customer.example:5432/identity';
  const ca = '-----BEGIN CERTIFICATE-----\\nZmFrZS1jZXJ0\\n-----END CERTIFICATE-----';
  assert.deepEqual(postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA: ca }), {
    rejectUnauthorized: true, ca,
  });
  assert.throws(
    () => postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA: 'not-a-certificate' }),
    /must contain a PEM-encoded CA certificate/,
  );
});

test('customer PostgreSQL TLS safely loads a CA bundle from a root-controlled file', () => {
  const connection = 'postgresql://customer:secret@db.customer.example:5432/identity';
  const ca = '-----BEGIN CERTIFICATE-----\\nZmFrZS1jZXJ0\\n-----END CERTIFICATE-----';
  const directory = mkdtempSync(join(tmpdir(), 'dii-postgres-ca-'));
  const file = join(directory, 'rds-ca.pem');
  const link = join(directory, 'rds-ca-link.pem');
  try {
    writeFileSync(file, ca, { mode: 0o444 });
    assert.deepEqual(postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA_FILE: file }), {
      rejectUnauthorized: true, ca,
    });
    assert.throws(() => postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA_FILE: 'relative/ca.pem' }), /absolute path/);
    assert.throws(() => postgresTlsConfiguration(connection, {
      IDENTITY_POSTGRES_SSL_CA: ca, IDENTITY_POSTGRES_SSL_CA_FILE: file,
    }), /Configure only one/);
    symlinkSync(file, link);
    assert.throws(() => postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA_FILE: link }), /Unable to safely read/);
    chmodSync(file, 0o644);
    assert.throws(() => postgresTlsConfiguration(connection, { IDENTITY_POSTGRES_SSL_CA_FILE: file }), /non-writable regular file/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});


test('PostgreSQL persistence wires MAS authorizers only when explicit evidence trust ports are supplied', () => {
  const pool = {
    async query() { return { rows: [] }; },
    async connect() { return { async query() { return { rows: [] }; }, release() {} }; },
  };
  const unavailable = createPostgresPersistence(pool, { masAuthorityId: 'mas-authority-a' });
  assert.equal(unavailable.masTenantOrganisationRegistry.authorityId, 'mas-authority-a');
  assert.equal(unavailable.masSubjectReferenceRegistry.authorizeLink, undefined);
  assert.equal(unavailable.masSubjectReferenceRegistry.authorizeRevoke, undefined);
  assert.equal(unavailable.masSubjectAuthorizers, null);

  const evidenceVerifier = {
    async verifyMasSubjectLink() { return { verified: false }; },
    async healthCheck() { return true; },
  };
  const configured = createPostgresPersistence(pool, {
    masAuthorityId: 'mas-authority-a',
    verifyTenantBindingEvidence: async () => ({ verified: false }),
    evidenceVerifier,
  });
  assert.equal(typeof configured.masTenantOrganisationRegistry.bind, 'function');
  assert.equal(typeof configured.masSubjectAuthorizers.authorizeLink, 'function');
  assert.equal(typeof configured.masSubjectAuthorizers.authorizeRevoke, 'function');
  assert.equal(configured.masSubjectReferenceRegistry.authorizeLink, configured.masSubjectAuthorizers.authorizeLink);
  assert.equal(configured.masSubjectReferenceRegistry.authorizeRevoke, configured.masSubjectAuthorizers.authorizeRevoke);
});
