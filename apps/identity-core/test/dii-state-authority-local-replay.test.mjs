import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { replayDiiStateAuthorityLocally } from '../src/dii-state-authority-local-replay.mjs';

const TENANT = 'local-replay-tenant';

function createDatabase({ withKv = false, kvRows = 0 } = {}) {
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
    INSERT INTO tenant_metadata VALUES ('local-replay-tenant');
    INSERT INTO state_records VALUES ('identity', 'record-1', '{"status":"active"}', NULL);
    INSERT INTO audit_events VALUES
      (1, 'receipt-1', 'identity.created', NULL, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1760000000, 'key-1', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 1760000000),
      (2, 'receipt-2', 'identity.updated', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1760000001, 'key-1', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', 1760000001);
    INSERT INTO audit_merkle_nodes VALUES
      (0, 0, 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'), (0, 1, 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'), (1, 0, 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee');
    INSERT INTO audit_merkle_state VALUES (1, 2);
    INSERT INTO idempotency VALUES
      ('createIdentity', 'idempotency-key-1', '{"created":true}', 1760000000),
      ('updateIdentity', 'idempotency-key-2', '{"updated":true}', 1760000001);
  `);
  if (withKv) {
    db.exec('CREATE TABLE __cf_kv (key TEXT PRIMARY KEY, value BLOB)');
    for (let i = 0; i < kvRows; i += 1) {
      db.prepare('INSERT INTO __cf_kv(key, value) VALUES(?, ?)').run('kv-' + i, Buffer.from('value'));
    }
  }
  return db;
}

function createTargetStorage() {
  const db = createDatabase();
  db.exec('DELETE FROM tenant_metadata; DELETE FROM state_records; DELETE FROM idempotency; DELETE FROM audit_events; DELETE FROM audit_merkle_nodes; DELETE FROM audit_merkle_state;');
  const sql = {
    exec(statement, ...args) {
      const trimmed = statement.trim();
      if (/^(SELECT|PRAGMA)/i.test(trimmed)) {
        const rows = db.prepare(statement).all(...args);
        return { toArray: () => rows };
      }
      db.prepare(statement).run(...args);
      return { toArray: () => [] };
    },
  };
  return {
    sql,
    transactionSync(callback) {
      db.exec('BEGIN IMMEDIATE');
      try { const value = callback(); db.exec('COMMIT'); return value; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
    db,
  };
}

test('replays all six application SQL tables into an empty local target', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  const result = replayDiiStateAuthorityLocally(source, target, { expectedTenantId: TENANT });

  assert.equal(result.ok, true);
  assert.equal(result.counts.tenant_metadata, 1);
  assert.equal(result.counts.state_records, 1);
  assert.equal(result.counts.audit_events, 2);
  assert.equal(result.counts.audit_merkle_nodes, 3);
  assert.equal(result.counts.audit_merkle_state, 1);
  assert.equal(result.counts.idempotency, 2);
  assert.equal(target.db.prepare('SELECT tenant_id FROM tenant_metadata').get().tenant_id, TENANT);
  assert.equal(target.db.prepare('SELECT value_json FROM state_records').get().value_json, '{"status":"active"}');
  assert.equal(target.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count, 2);
  assert.equal(target.db.prepare('SELECT COUNT(*) AS count FROM audit_merkle_nodes').get().count, 3);
  assert.equal(target.db.prepare('SELECT tree_size FROM audit_merkle_state').get().tree_size, 2);
  assert.equal(target.db.prepare('SELECT COUNT(*) AS count FROM idempotency').get().count, 2);
  assert.equal(target.db.prepare('SELECT proof_signature FROM audit_events WHERE sequence = 2').get().proof_signature, 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB');
  assert.match(result.recovery, /LOCAL\/TEST APPLICATION-LEVEL RECONSTRUCTION ONLY/);
  source.close();
  target.db.close();
});

test('rejects a tenant mismatch before writing to the target', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  assert.throws(
    () => replayDiiStateAuthorityLocally(source, target, { expectedTenantId: 'different-tenant' }),
    /RECOVERY_TENANT_BINDING_MISMATCH/,
  );
  assert.equal(target.db.prepare('SELECT COUNT(*) AS count FROM tenant_metadata').get().count, 0);
  source.close();
  target.db.close();
});

test('refuses to overwrite a non-empty target', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  target.db.prepare('INSERT INTO tenant_metadata(tenant_id) VALUES(?)').run('already-bound');
  assert.throws(
    () => replayDiiStateAuthorityLocally(source, target, { expectedTenantId: TENANT }),
    /LOCAL_REPLAY_TARGET_NOT_EMPTY/,
  );
  assert.equal(target.db.prepare('SELECT tenant_id FROM tenant_metadata').get().tenant_id, 'already-bound');
  source.close();
  target.db.close();
});

test('fails closed when the source contains non-empty Durable Object KV data', () => {
  const source = createDatabase({ withKv: true, kvRows: 1 });
  const target = createTargetStorage();
  assert.throws(
    () => replayDiiStateAuthorityLocally(source, target, { expectedTenantId: TENANT }),
    /LOCAL_REPLAY_KV_DATA_UNSUPPORTED/,
  );
  assert.equal(target.db.prepare('SELECT COUNT(*) AS count FROM tenant_metadata').get().count, 0);
  source.close();
  target.db.close();
});

test('rejects attempts to enable overwrite mode', () => {
  const source = createDatabase();
  const target = createTargetStorage();
  assert.throws(
    () => replayDiiStateAuthorityLocally(source, target, {
      expectedTenantId: TENANT,
      allowNonEmptyTarget: true,
    }),
    /LOCAL_REPLAY_OVERWRITE_NOT_SUPPORTED/,
  );
  source.close();
  target.db.close();
});
