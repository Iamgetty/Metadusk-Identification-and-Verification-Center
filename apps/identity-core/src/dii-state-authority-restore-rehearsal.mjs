import { qualifyDiiRecoveryDatabase } from './dii-state-authority-recovery-contract.mjs';
import { replayDiiStateAuthorityLocally } from './dii-state-authority-local-replay.mjs';

const TABLES = Object.freeze([
  'tenant_metadata',
  'state_records',
  'audit_events',
  'audit_merkle_nodes',
  'audit_merkle_state',
  'idempotency',
]);

/**
 * Runs an application-level recovery rehearsal between disposable local/test
 * SQLite adapters. It never opens cloud APIs, changes a live Durable Object,
 * or treats this reconstruction as a production archive restore.
 */
export function rehearseDiiStateAuthorityRestore(sourceDatabase, targetStorage, {
  expectedTenantId,
  targetDatabase = targetStorage?.recoveryDatabase,
} = {}) {
  if (!targetDatabase || typeof targetDatabase.prepare !== 'function') {
    throw new TypeError('RESTORE_REHEARSAL_TARGET_DATABASE_REQUIRED');
  }

  const replay = replayDiiStateAuthorityLocally(sourceDatabase, targetStorage, {
    expectedTenantId,
  });
  const targetQualification = qualifyDiiRecoveryDatabase(targetDatabase, {
    expectedTenantId,
  });

  const restoredCounts = Object.fromEntries(TABLES.map(table => {
    const row = targetDatabase.prepare('SELECT COUNT(*) AS count FROM ' + table).get();
    if (!row || !Number.isSafeInteger(row.count) || row.count < 0) {
      throw new Error('RESTORE_REHEARSAL_TARGET_COUNT_INVALID');
    }
    return [table, row.count];
  }));

  for (const table of TABLES) {
    if (restoredCounts[table] !== replay.counts[table]) {
      throw new Error('RESTORE_REHEARSAL_ROW_COUNT_MISMATCH');
    }
  }
  if (targetQualification.auditEventCount !== replay.sourceQualification.auditEventCount ||
      targetQualification.merkleTreeSize !== replay.sourceQualification.merkleTreeSize ||
      targetQualification.stateRecordCount !== replay.sourceQualification.stateRecordCount ||
      targetQualification.idempotencyRecordCount !== replay.sourceQualification.idempotencyRecordCount) {
    throw new Error('RESTORE_REHEARSAL_RECOVERY_INVARIANT_MISMATCH');
  }

  return Object.freeze({
    ok: true,
    tenantId: expectedTenantId,
    counts: Object.freeze(restoredCounts),
    sourceIntegrity: replay.sourceQualification.integrity,
    restoredIntegrity: targetQualification.integrity,
    recovery: 'LOCAL/TEST APPLICATION-LEVEL RESTORE REHEARSAL ONLY — Cloudflare archive import and production restore not performed',
  });
}
