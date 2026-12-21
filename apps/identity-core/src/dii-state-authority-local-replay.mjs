import { qualifyDiiRecoveryDatabase } from './dii-state-authority-recovery-contract.mjs';

const TABLES = Object.freeze([
  {
    name: 'tenant_metadata',
    select: 'SELECT tenant_id FROM tenant_metadata ORDER BY tenant_id',
    insert: 'INSERT INTO tenant_metadata(tenant_id) VALUES(?)',
    values: row => [row.tenant_id],
  },
  {
    name: 'state_records',
    select: 'SELECT kind, record_key, value_json, expires_at FROM state_records ORDER BY kind, record_key',
    insert: 'INSERT INTO state_records(kind, record_key, value_json, expires_at) VALUES(?,?,?,?)',
    values: row => [row.kind, row.record_key, row.value_json, row.expires_at],
  },
  {
    name: 'audit_events',
    select: 'SELECT sequence, receipt_id, event_type, subject, digest, created_at, key_id, proof_signature, proof_issued_at FROM audit_events ORDER BY sequence',
    insert: 'INSERT INTO audit_events(sequence, receipt_id, event_type, subject, digest, created_at, key_id, proof_signature, proof_issued_at) VALUES(?,?,?,?,?,?,?,?,?)',
    values: row => [row.sequence, row.receipt_id, row.event_type, row.subject, row.digest, row.created_at, row.key_id, row.proof_signature, row.proof_issued_at],
  },
  {
    name: 'audit_merkle_nodes',
    select: 'SELECT level, node_index, hash FROM audit_merkle_nodes ORDER BY level, node_index',
    insert: 'INSERT INTO audit_merkle_nodes(level, node_index, hash) VALUES(?,?,?)',
    values: row => [row.level, row.node_index, row.hash],
  },
  {
    name: 'audit_merkle_state',
    select: 'SELECT id, tree_size FROM audit_merkle_state ORDER BY id',
    insert: 'INSERT INTO audit_merkle_state(id, tree_size) VALUES(?,?)',
    values: row => [row.id, row.tree_size],
  },
  {
    name: 'idempotency',
    select: 'SELECT operation, idempotency_key, result_json, created_at FROM idempotency ORDER BY operation, idempotency_key',
    insert: 'INSERT INTO idempotency(operation, idempotency_key, result_json, created_at) VALUES(?,?,?,?)',
    values: row => [row.operation, row.idempotency_key, row.result_json, row.created_at],
  },
]);

const DELETE_ORDER = [
  'idempotency', 'audit_merkle_nodes', 'audit_events',
  'state_records', 'audit_merkle_state', 'tenant_metadata',
];

function listRows(database, sql) {
  return database.prepare(sql).all();
}

/**
 * Reconstructs DII application SQL rows into a disposable local/test Durable
 * Object storage adapter. This is NOT a Cloudflare archive import, bookmark
 * restore, or production recovery operation.
 *
 * The caller must provide a disposable target whose sql.exec and
 * transactionSync methods are backed by a local/test DO storage implementation.
 */
export function replayDiiStateAuthorityLocally(sourceDatabase, targetStorage, {
  expectedTenantId,
  allowNonEmptyTarget = false,
} = {}) {
  if (!sourceDatabase || typeof sourceDatabase.prepare !== 'function') {
    throw new TypeError('LOCAL_REPLAY_SOURCE_INVALID');
  }
  if (!targetStorage || !targetStorage.sql ||
      typeof targetStorage.sql.exec !== 'function' ||
      typeof targetStorage.transactionSync !== 'function') {
    throw new TypeError('LOCAL_REPLAY_TARGET_INVALID');
  }
  if (allowNonEmptyTarget !== false) {
    throw new Error('LOCAL_REPLAY_OVERWRITE_NOT_SUPPORTED');
  }

  const qualification = qualifyDiiRecoveryDatabase(sourceDatabase, { expectedTenantId });
  const sourceTables = new Set(listRows(sourceDatabase,
    "SELECT name FROM sqlite_master WHERE type = 'table'").map(row => row.name));

  // SQLite-backed Durable Objects may contain KV data in this internal table.
  // Never silently omit it: this adapter only reconstructs the six DII SQL tables.
  if (sourceTables.has('__cf_kv')) {
    const kvCount = listRows(sourceDatabase, 'SELECT COUNT(*) AS count FROM __cf_kv')[0]?.count ?? 0;
    if (kvCount !== 0) throw new Error('LOCAL_REPLAY_KV_DATA_UNSUPPORTED');
  }

  const sourceRows = new Map(TABLES.map(table => [
    table.name,
    listRows(sourceDatabase, table.select),
  ]));

  const targetSql = targetStorage.sql;
  const targetNames = new Set(targetSql.exec(
    "SELECT name FROM sqlite_master WHERE type = 'table'",
  ).toArray().map(row => row.name));
  for (const table of TABLES) {
    if (!targetNames.has(table.name)) throw new Error('LOCAL_REPLAY_TARGET_SCHEMA_MISSING');
  }

  const existingTenantRows = targetSql.exec(
    'SELECT tenant_id FROM tenant_metadata',
  ).toArray();
  if (existingTenantRows.length !== 0) {
    throw new Error('LOCAL_REPLAY_TARGET_NOT_EMPTY');
  }
  for (const tableName of DELETE_ORDER) {
    const count = targetSql.exec('SELECT COUNT(*) AS count FROM ' + tableName).toArray()[0]?.count ?? 0;
    if (count !== 0) throw new Error('LOCAL_REPLAY_TARGET_NOT_EMPTY');
  }

  targetStorage.transactionSync(() => {
    for (const tableName of DELETE_ORDER) {
      targetSql.exec('DELETE FROM ' + tableName);
    }
    for (const table of TABLES) {
      for (const row of sourceRows.get(table.name)) {
        targetSql.exec(table.insert, ...table.values(row));
      }
    }
  });

  return Object.freeze({
    ok: true,
    tenantId: expectedTenantId,
    counts: Object.freeze(Object.fromEntries(
      TABLES.map(table => [table.name, sourceRows.get(table.name).length]),
    )),
    sourceQualification: qualification,
    kv: 'NOT IMPORTED — only application SQL tables are replayed',
    recovery: 'LOCAL/TEST APPLICATION-LEVEL RECONSTRUCTION ONLY — not Cloudflare archive import or production restore',
  });
}
