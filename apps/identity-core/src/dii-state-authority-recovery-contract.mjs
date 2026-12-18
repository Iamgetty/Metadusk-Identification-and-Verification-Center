const REQUIRED_TABLES = [
  'tenant_metadata',
  'state_records',
  'audit_events',
  'audit_merkle_nodes',
  'audit_merkle_state',
  'idempotency',
];

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function rows(database, sql, ...args) {
  return database.prepare(sql).all(...args);
}

/**
 * Read-only qualification of a DII State Authority SQLite snapshot.
 * This deliberately does not mutate a database or import data into a Durable Object.
 */
export function qualifyDiiRecoveryDatabase(database, {
  expectedTenantId,
  expectedSchemaVersion = 1,
} = {}) {
  if (!database || typeof database.prepare !== 'function') {
    throw new TypeError('RECOVERY_DATABASE_ADAPTER_INVALID');
  }
  if (typeof expectedTenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(expectedTenantId)) {
    throw new Error('RECOVERY_EXPECTED_TENANT_INVALID');
  }

  const integrity = rows(database, 'PRAGMA integrity_check');
  if (integrity.length !== 1 || integrity[0].integrity_check !== 'ok') {
    throw new Error('RECOVERY_SQLITE_INTEGRITY_FAILED');
  }

  const tableRows = rows(database,
    "SELECT name FROM sqlite_master WHERE type = 'table'");
  const tables = new Set(tableRows.map(row => row.name));
  for (const table of REQUIRED_TABLES) {
    if (!tables.has(table)) throw new Error('RECOVERY_SCHEMA_TABLE_MISSING');
  }

  const tenantRows = rows(database, 'SELECT tenant_id FROM tenant_metadata');
  if (tenantRows.length !== 1 || tenantRows[0].tenant_id !== expectedTenantId) {
    throw new Error('RECOVERY_TENANT_BINDING_MISMATCH');
  }

  const audit = rows(database,
    'SELECT sequence, receipt_id, digest, created_at, key_id, proof_signature, proof_issued_at ' +
    'FROM audit_events ORDER BY sequence ASC');
  for (let index = 0; index < audit.length; index += 1) {
    const event = audit[index];
    if (event.sequence !== index + 1 ||
        typeof event.receipt_id !== 'string' || event.receipt_id.length < 1 ||
        !/^[a-f0-9]{64}$/.test(event.digest) ||
        !Number.isSafeInteger(event.created_at) || event.created_at < 1 ||
        typeof event.key_id !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(event.key_id) ||
        typeof event.proof_signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(event.proof_signature) ||
        !Number.isSafeInteger(event.proof_issued_at)) {
      throw new Error('RECOVERY_AUDIT_SEQUENCE_OR_PROOF_INVALID');
    }
  }

  const merkle = rows(database, 'SELECT tree_size FROM audit_merkle_state WHERE id = 1');
  if (merkle.length !== 1 || merkle[0].tree_size !== audit.length) {
    throw new Error('RECOVERY_MERKLE_SIZE_MISMATCH');
  }
  if (audit.length > 0) {
    const nodes = rows(database, 'SELECT level, node_index, hash FROM audit_merkle_nodes');
    if (nodes.length === 0 || nodes.some(node =>
      !Number.isSafeInteger(node.level) || node.level < 0 ||
      !Number.isSafeInteger(node.node_index) || node.node_index < 0 ||
      !/^[a-f0-9]{64}$/.test(node.hash))) {
      throw new Error('RECOVERY_MERKLE_NODES_INVALID');
    }
  }

  const state = rows(database, 'SELECT kind, record_key, value_json, expires_at FROM state_records');
  for (const record of state) {
    if (typeof record.kind !== 'string' || !record.kind ||
        typeof record.record_key !== 'string' || !record.record_key) {
      throw new Error('RECOVERY_STATE_RECORD_INVALID');
    }
    let parsed;
    try { parsed = JSON.parse(record.value_json); }
    catch { throw new Error('RECOVERY_STATE_RECORD_JSON_INVALID'); }
    if (!object(parsed) && !Array.isArray(parsed)) {
      throw new Error('RECOVERY_STATE_RECORD_VALUE_INVALID');
    }
    if (record.expires_at !== null &&
        (!Number.isSafeInteger(record.expires_at) || record.expires_at < 0)) {
      throw new Error('RECOVERY_STATE_RECORD_EXPIRY_INVALID');
    }
  }

  const idempotency = rows(database,
    'SELECT operation, idempotency_key, result_json, created_at FROM idempotency');
  for (const entry of idempotency) {
    if (typeof entry.operation !== 'string' || !entry.operation ||
        typeof entry.idempotency_key !== 'string' || entry.idempotency_key.length < 8 ||
        !Number.isSafeInteger(entry.created_at) || entry.created_at < 1) {
      throw new Error('RECOVERY_IDEMPOTENCY_RECORD_INVALID');
    }
    try { JSON.parse(entry.result_json); }
    catch { throw new Error('RECOVERY_IDEMPOTENCY_JSON_INVALID'); }
  }

  return Object.freeze({
    ok: true,
    expectedSchemaVersion,
    tenantId: expectedTenantId,
    auditEventCount: audit.length,
    merkleTreeSize: merkle[0].tree_size,
    stateRecordCount: state.length,
    idempotencyRecordCount: idempotency.length,
    integrity: 'sqlite, schema, tenant binding, audit sequence/proof shape, Merkle size, state JSON and idempotency records checked',
    restore: 'NOT PERFORMED — read-only qualification only',
  });
}
