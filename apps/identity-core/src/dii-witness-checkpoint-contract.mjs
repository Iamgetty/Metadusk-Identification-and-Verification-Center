import { createHash } from 'node:crypto';

const HEX_64 = /^[a-f0-9]{64}$/;
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function checkpointPayload(checkpoint) {
  return JSON.stringify({
    tenantId: checkpoint.tenantId,
    treeSize: checkpoint.treeSize,
    rootHash: checkpoint.rootHash,
    witnessedAt: checkpoint.witnessedAt,
    previousCheckpointDigest: checkpoint.previousCheckpointDigest ?? null,
  });
}

export function digestDiiWitnessCheckpoint(checkpoint) {
  return createHash('sha256').update(checkpointPayload(checkpoint)).digest('hex');
}

/**
 * Validate a candidate checkpoint against the last independently persisted
 * witness checkpoint. This is a pure contract: it does not persist witness
 * state and is not a substitute for an independently operated witness service.
 */
export function qualifyDiiWitnessAdvance(previous, candidate) {
  if (!candidate || typeof candidate !== 'object' ||
      typeof candidate.tenantId !== 'string' || !TENANT.test(candidate.tenantId) ||
      !Number.isSafeInteger(candidate.treeSize) || candidate.treeSize < 0 ||
      !HEX_64.test(candidate.rootHash) ||
      !Number.isSafeInteger(candidate.witnessedAt) || candidate.witnessedAt < 1 ||
      (candidate.previousCheckpointDigest !== null &&
       candidate.previousCheckpointDigest !== undefined &&
       !HEX_64.test(candidate.previousCheckpointDigest)) ||
      !HEX_64.test(candidate.checkpointDigest ?? '')) {
    throw new Error('DII_WITNESS_CHECKPOINT_INVALID');
  }

  if (digestDiiWitnessCheckpoint(candidate) !== candidate.checkpointDigest) {
    throw new Error('DII_WITNESS_CHECKPOINT_DIGEST_INVALID');
  }

  if (previous === null || previous === undefined) {
    if (candidate.previousCheckpointDigest !== null &&
        candidate.previousCheckpointDigest !== undefined) {
      throw new Error('DII_WITNESS_GENESIS_LINK_INVALID');
    }
    return Object.freeze({ ok: true, decision: 'ACCEPT_GENESIS', treeSize: candidate.treeSize });
  }

  if (!previous || previous.tenantId !== candidate.tenantId ||
      !Number.isSafeInteger(previous.treeSize) || previous.treeSize < 0 ||
      !HEX_64.test(previous.checkpointDigest ?? '')) {
    throw new Error('DII_WITNESS_PREVIOUS_CHECKPOINT_INVALID');
  }

  if (candidate.treeSize < previous.treeSize) {
    throw new Error('DII_WITNESS_ROLLBACK_REJECTED');
  }
  if (candidate.treeSize === previous.treeSize) {
    if (candidate.rootHash !== previous.rootHash ||
        candidate.checkpointDigest !== previous.checkpointDigest) {
      throw new Error('DII_WITNESS_EQUAL_SIZE_CONFLICT');
    }
    return Object.freeze({ ok: true, decision: 'ACCEPT_IDEMPOTENT', treeSize: candidate.treeSize });
  }
  if (candidate.previousCheckpointDigest !== previous.checkpointDigest) {
    throw new Error('DII_WITNESS_CHAIN_LINK_INVALID');
  }
  if (candidate.witnessedAt < previous.witnessedAt) {
    throw new Error('DII_WITNESS_TIME_ROLLBACK_REJECTED');
  }

  return Object.freeze({ ok: true, decision: 'ACCEPT_ADVANCE', treeSize: candidate.treeSize });
}
