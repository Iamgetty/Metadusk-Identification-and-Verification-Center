import { verifyPortableAuditMerkleConsistency } from './portable-audit-merkle-consistency.mjs';

function fail(message, code = 'PORTABLE_AUDIT_WITNESS_INVALID') {
  return Object.assign(new Error(message), { code });
}
function validCheckpoint(value) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    value.version === 1 && typeof value.keyId === 'string' && value.keyId.length > 0 && value.keyId.length <= 128 &&
    typeof value.tenantId === 'string' && value.tenantId.length > 0 && value.tenantId.length <= 128 &&
    Number.isSafeInteger(value.treeSize) && value.treeSize >= 1 &&
    /^[a-f0-9]{64}$/.test(value.rootHash ?? '') && Number.isSafeInteger(value.issuedAt) && value.issuedAt > 0 &&
    typeof value.signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(value.signature);
}

/**
 * Verifies and advances an independently durable per-tenant checkpoint.
 * The witness must be operationally independent and implement atomic CAS.
 */
export function createPortableAuditCheckpointWitness({ witness, trustedKeys, clock = () => Date.now() } = {}) {
  if (!witness || typeof witness.read !== 'function' || typeof witness.advance !== 'function') {
    throw new TypeError('An independent durable audit checkpoint witness with read() and advance() is required.');
  }
  const keys = trustedKeys instanceof Map ? trustedKeys : new Map(
    Array.isArray(trustedKeys) ? trustedKeys.map(item => [item.keyId, item.publicKey]) : [],
  );
  if (keys.size === 0) throw new TypeError('At least one trusted audit checkpoint verification key is required.');

  async function verifyAndAdvance({ tenantId, checkpoint, consistencyPath }) {
    if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId) ||
        !validCheckpoint(checkpoint) || checkpoint.tenantId !== tenantId ||
        !Array.isArray(consistencyPath) || consistencyPath.length > 64) {
      throw fail('Audit checkpoint witness request is invalid.');
    }
    const publicKey = keys.get(checkpoint.keyId);
    if (!publicKey) throw fail('Audit checkpoint uses an unknown trusted key.', 'PORTABLE_AUDIT_WITNESS_KEY_UNKNOWN');
    const nowSeconds = Math.floor(clock() / 1000);
    const existing = await witness.read({ tenantId });

    if (existing === null) {
      if (checkpoint.treeSize !== 1 || consistencyPath.length !== 0) {
        throw fail('Initial audit witness must begin at the first checkpoint.', 'PORTABLE_AUDIT_WITNESS_BOOTSTRAP_INVALID');
      }
      const bootstrap = verifyPortableAuditMerkleConsistency({
        oldCheckpoint: checkpoint, newCheckpoint: checkpoint, consistencyPath: [],
        publicKey, expectedKeyId: checkpoint.keyId, tenantId, nowSeconds,
      });
      if (bootstrap.verified !== true) throw fail('Initial audit checkpoint signature is invalid.',
        'PORTABLE_AUDIT_CONSISTENCY_FAILED');
    } else {
      if (!validCheckpoint(existing) || existing.tenantId !== tenantId) {
        throw fail('Stored audit checkpoint witness is malformed or cross-tenant.', 'PORTABLE_AUDIT_WITNESS_CORRUPT');
      }
      if (existing.keyId !== checkpoint.keyId) {
        throw fail('Audit checkpoint key rotation requires an explicitly qualified cross-key transition.',
          'PORTABLE_AUDIT_WITNESS_KEY_TRANSITION_REQUIRED');
      }
      if (checkpoint.treeSize < existing.treeSize ||
          (checkpoint.treeSize === existing.treeSize && checkpoint.rootHash !== existing.rootHash)) {
        throw fail('Audit checkpoint rollback or same-size fork detected.', 'PORTABLE_AUDIT_ROLLBACK_DETECTED');
      }
      const consistency = verifyPortableAuditMerkleConsistency({
        oldCheckpoint: existing, newCheckpoint: checkpoint, consistencyPath,
        publicKey, expectedKeyId: checkpoint.keyId, tenantId, nowSeconds,
      });
      if (consistency.verified !== true) throw fail(
        'Audit checkpoint does not prove append-only extension from the independently witnessed checkpoint.',
        'PORTABLE_AUDIT_CONSISTENCY_FAILED');
      // A retry of an already-witnessed checkpoint is a successful no-op.
      // This also makes a retry safe when a competing request won the CAS.
      if (checkpoint.treeSize === existing.treeSize &&
          checkpoint.rootHash === existing.rootHash) {
        return Object.freeze({
          verified: true, appendOnlyVerified: true, rollbackResistant: true,
          tenantId, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash,
        });
      }
    }

    const result = await witness.advance({
      tenantId, expectedTreeSize: existing?.treeSize ?? 0,
      expectedRootHash: existing?.rootHash ?? null, checkpoint, consistencyPath,
    });
    if (!result || result.advanced !== true ||
        result.treeSize !== checkpoint.treeSize || result.rootHash !== checkpoint.rootHash) {
      throw fail('Independent audit witness compare-and-set failed; checkpoint was not accepted.',
        'PORTABLE_AUDIT_WITNESS_CAS_FAILED');
    }
    return Object.freeze({
      verified: true, appendOnlyVerified: true, rollbackResistant: true,
      tenantId, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash,
    });
  }
  return Object.freeze({ verifyAndAdvance });
}
