import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { rehearseDiiStateAuthorityRestore } from '../src/dii-state-authority-restore-rehearsal.mjs';

const TENANT = 'restore-rehearsal-tenant';

function createDatabase({ populated = true } = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE tenant_metadata (tenant_id TEXT PRIMARY KEY);
    CREATE TABLE state_records (
      kind TEXT NOT NULL, record_key TEXT NOT NULL, value_json TEXT NOT NULL,
      expires_at INTEGER, PRIMARY KEY(kind, record_key)
    );
    CREATE TABLE audit_events (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT, receipt_id TEXT NOT NULL UNIQUE,
      event_type TEXT NOT NULL, subject TEXT, digest TEXT NOT NULL,
      created_at INTEGER NOT NULL, key_id TEXT NOT NULL,
      proof_signature TEXT NOT NULL, proof_issued_at INTEGER NOT NULL
    );
    CREATE TABLE audit_merkle_nodes (
      level INTEGER NOT NULL, node_index INTEGER NOT NULL, hash TEXT NOT NULL,
      PRIMARY KEY(level, node_index)
    );
    CREATE TABLE audit_merkle_state (
      id INTEGER PRIMARY KEY CHECK(id = 1), tree_size INTEGER NOT NULL
    );
    CREATE TABLE idempotency (
      operation TEXT NOT NULL, idempotency_key TEXT NOT NULL,
      result_json TEXT NOT NULL, created_at INTEGER NOT NULL,
      PRIMARY KEY(operation, idempotency_key)
    );
  `);
  if (populated) {
    db.exec(`
      INSERT INTO tenant_metadata VALUES ('restore-rehearsal-tenant');
      INSERT INTO state_records VALUES ('identity', 'synthetic-1', '{"status":"active"}', NULL);
      INSERT INTO audit_events VALUES
        (1, 'receipt-1', 'identity.created', NULL, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1760000000, 'fixture-key', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 1760000000);
      INSERT INTO audit_merkle_nodes VALUES (0, 0, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
      INSERT INTO audit_merkle_state VALUES (1, 1);
      INSERT INTO idempotency VALUES ('createIdentity', 'idempotency-key-1', '{"created":true}', 1760000000);
    `);
  }
  return db;
}

function createTargetStorage() {
  const db = createDatabase({ populated: false });
  const sql = {
    exec(statement, ...args) {
      if (/^(SELECT|PRAGMA)/i.test(statement.trim())) {
        const rows = db.prepare(statement).all(...args);
        return { toArray: () => rows };
      }
      db.prepare(statement).run(...args);
      return { toArray: () => [] };
    },
  };
  return {
    sql,
    recoveryDatabase: db,
    transactionSync(callback) {
      db.exec('BEGIN IMMEDIATE');
      try { const result = callback(); db.exec('COMMIT'); return result; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
  };
}

test('rehearses all six application tables into an isolated empty target and requalifies restored state', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  try {
    const result = rehearseDiiStateAuthorityRestore(source, target, { expectedTenantId: TENANT });
    assert.equal(result.ok, true);
    assert.equal(result.tenantId, TENANT);
    assert.deepEqual(result.counts, {
      tenant_metadata: 1, state_records: 1, audit_events: 1,
      audit_merkle_nodes: 1, audit_merkle_state: 1, idempotency: 1,
    });
    assert.match(result.recovery, /LOCAL\/TEST APPLICATION-LEVEL RESTORE REHEARSAL ONLY/);
    assert.match(result.recovery, /production restore not performed/);
  } finally {
    source.close();
    target.recoveryDatabase.close();
  }
});

test('rejects a mismatched tenant before writing the target', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  try {
    assert.throws(
      () => rehearseDiiStateAuthorityRestore(source, target, { expectedTenantId: 'another-tenant' }),
      /RECOVERY_TENANT_BINDING_MISMATCH/,
    );
    assert.equal(target.recoveryDatabase.prepare('SELECT COUNT(*) AS count FROM tenant_metadata').get().count, 0);
  } finally {
    source.close();
    target.recoveryDatabase.close();
  }
});

test('rejects a target database that does not reflect the replayed state', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  const unrelated = createDatabase({ populated: false });
  try {
    assert.throws(
      () => rehearseDiiStateAuthorityRestore(source, target, {
        expectedTenantId: TENANT, targetDatabase: unrelated,
      }),
      /RECOVERY_TENANT_BINDING_MISMATCH/,
    );
  } finally {
    source.close();
    target.recoveryDatabase.close();
    unrelated.close();
  }
});

test('refuses to overwrite a non-empty local target', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  try {
    target.recoveryDatabase.prepare('INSERT INTO tenant_metadata VALUES (?)').run('existing-tenant');
    assert.throws(
      () => rehearseDiiStateAuthorityRestore(source, target, { expectedTenantId: TENANT }),
      /LOCAL_REPLAY_TARGET_NOT_EMPTY/,
    );
    assert.equal(target.recoveryDatabase.prepare('SELECT tenant_id FROM tenant_metadata').get().tenant_id, 'existing-tenant');
  } finally {
    source.close();
    target.recoveryDatabase.close();
  }
});
