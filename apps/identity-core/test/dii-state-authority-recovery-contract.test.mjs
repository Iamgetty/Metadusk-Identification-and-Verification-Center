import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { qualifyDiiRecoveryDatabase } from '../src/dii-state-authority-recovery-contract.mjs';

const tenantId = 'tenant-recovery-test';

function databaseFixture() {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE tenant_metadata (tenant_id TEXT PRIMARY KEY);
    CREATE TABLE state_records (kind TEXT NOT NULL, record_key TEXT NOT NULL, value_json TEXT NOT NULL, expires_at INTEGER, PRIMARY KEY(kind, record_key));
    CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, receipt_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL, subject TEXT, digest TEXT NOT NULL, created_at INTEGER NOT NULL, key_id TEXT NOT NULL, proof_signature TEXT NOT NULL, proof_issued_at INTEGER NOT NULL);
    CREATE TABLE audit_merkle_nodes (level INTEGER NOT NULL, node_index INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(level, node_index));
    CREATE TABLE audit_merkle_state (id INTEGER PRIMARY KEY CHECK(id = 1), tree_size INTEGER NOT NULL);
    CREATE TABLE idempotency (operation TEXT NOT NULL, idempotency_key TEXT NOT NULL, result_json TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(operation, idempotency_key));
    INSERT INTO tenant_metadata VALUES ('tenant-recovery-test');
    INSERT INTO audit_merkle_state VALUES (1, 1);
    INSERT INTO audit_events VALUES (1, 'receipt-1', 'credential.issued', NULL, '${Math.floor(Date.now()/1000)}', '${"a".repeat(64)}', '${Math.floor(Date.now()/1000)}', 'test-key-v1', '${"A".repeat(86)}', '${Math.floor(Date.now()/1000)}');
    INSERT INTO audit_merkle_nodes VALUES (0, 0, '${"b".repeat(64)}');
    INSERT INTO state_records VALUES ('credential', 'credential-1', '{"credentialId":"credential-1","status":"active"}', NULL);
    INSERT INTO idempotency VALUES ('registerCredential', 'idempotency-key-1', '{"ok":true}', '${Math.floor(Date.now()/1000)}');
  `);
  return db;
}

test('qualifies a structurally consistent DII recovery database without modifying it', () => {
  const db = databaseFixture();
  try {
    const result = qualifyDiiRecoveryDatabase(db, { expectedTenantId: tenantId });
    assert.equal(result.ok, true);
    assert.equal(result.auditEventCount, 1);
    assert.equal(result.merkleTreeSize, 1);
    assert.match(result.restore, /NOT PERFORMED/);
  } finally { db.close(); }
});

test('rejects a snapshot bound to a different tenant', () => {
  const db = databaseFixture();
  try {
    assert.throws(() => qualifyDiiRecoveryDatabase(db, { expectedTenantId: 'other-tenant' }),
      /RECOVERY_TENANT_BINDING_MISMATCH/);
  } finally { db.close(); }
});

test('rejects audit sequence and Merkle size discontinuity', () => {
  const db = databaseFixture();
  try {
    db.prepare('UPDATE audit_merkle_state SET tree_size = 0 WHERE id = 1').run();
    assert.throws(() => qualifyDiiRecoveryDatabase(db, { expectedTenantId: tenantId }),
      /RECOVERY_MERKLE_SIZE_MISMATCH/);
  } finally { db.close(); }
});

test('rejects malformed persisted JSON', () => {
  const db = databaseFixture();
  try {
    db.prepare("UPDATE state_records SET value_json = '{bad-json'").run();
    assert.throws(() => qualifyDiiRecoveryDatabase(db, { expectedTenantId: tenantId }),
      /RECOVERY_STATE_RECORD_JSON_INVALID/);
  } finally { db.close(); }
});
