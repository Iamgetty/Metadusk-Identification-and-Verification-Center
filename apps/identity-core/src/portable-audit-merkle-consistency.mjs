import { createHash, verify as verifySignature } from 'node:crypto';

const HASH = /^[a-f0-9]{64}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;

function invalid() {
  return Object.freeze({ verified: false, reason: 'invalid-consistency-proof' });
}

function decodeHash(value) {
  return typeof value === 'string' && HASH.test(value) ? Buffer.from(value, 'hex') : null;
}

function nodeHash(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}

function verifyCheckpoint(checkpoint, publicKey, { expectedKeyId, tenantId, nowSeconds }) {
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 1 || !checkpoint || checkpoint.version !== 1 ||
      checkpoint.keyId !== expectedKeyId || checkpoint.tenantId !== tenantId ||
      !Number.isSafeInteger(checkpoint.treeSize) || checkpoint.treeSize < 1 ||
      !HASH.test(checkpoint.rootHash ?? '') ||
      !Number.isSafeInteger(checkpoint.issuedAt) || checkpoint.issuedAt < 1 ||
      checkpoint.issuedAt > nowSeconds + 30 ||
      !SIGNATURE.test(checkpoint.signature ?? '') || !publicKey) return false;

  const payload = JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]);
  const header = Buffer.from(JSON.stringify({
    alg: 'EdDSA', typ: 'JWT', kid: checkpoint.keyId,
  })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    version: checkpoint.version, keyId: checkpoint.keyId, tenantId: checkpoint.tenantId,
    treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt,
  })).toString('base64url');
  const signature = Buffer.from(checkpoint.signature, 'base64url');
  try {
    return signature.length === 64 && (
      verifySignature(null, Buffer.from(payload, 'utf8'), publicKey, signature) ||
      verifySignature(null, Buffer.from(header + '.' + claims, 'utf8'), publicKey, signature)
    );
  } catch {
    return false;
  } finally {
    signature.fill(0);
  }
}

/**
 * Verifies an RFC 6962 consistency proof between two signed tree checkpoints.
 * This proves append-only extension between these two checkpoints only. It
 * does not establish freshness or prevent rollback unless the caller also
 * compares the new checkpoint with a durable independent witness.
 */
export function verifyPortableAuditMerkleConsistency({
  oldCheckpoint,
  newCheckpoint,
  consistencyPath,
  publicKey,
  expectedKeyId,
  tenantId,
  nowSeconds,
}) {
  try {
    if (!verifyCheckpoint(oldCheckpoint, publicKey, { expectedKeyId, tenantId, nowSeconds }) ||
        !verifyCheckpoint(newCheckpoint, publicKey, { expectedKeyId, tenantId, nowSeconds }) ||
        newCheckpoint.treeSize < oldCheckpoint.treeSize ||
        newCheckpoint.issuedAt < oldCheckpoint.issuedAt ||
        !Array.isArray(consistencyPath) || consistencyPath.length > 64) return invalid();

    const oldRoot = decodeHash(oldCheckpoint.rootHash);
    const newRoot = decodeHash(newCheckpoint.rootHash);
    if (!oldRoot || !newRoot) return invalid();

    if (oldCheckpoint.treeSize === newCheckpoint.treeSize) {
      const valid = consistencyPath.length === 0 && oldRoot.equals(newRoot);
      oldRoot.fill(0);
      newRoot.fill(0);
      return valid
        ? Object.freeze({ verified: true, oldTreeSize: oldCheckpoint.treeSize, newTreeSize: newCheckpoint.treeSize })
        : invalid();
    }

    let first = oldCheckpoint.treeSize - 1;
    let second = newCheckpoint.treeSize - 1;
    while (first % 2 === 1) {
      first = Math.floor(first / 2);
      second = Math.floor(second / 2);
    }

    let firstRoot;
    let secondRoot;
    let offset = 0;
    if (first === 0) {
      firstRoot = Buffer.from(oldRoot);
      secondRoot = Buffer.from(oldRoot);
    } else {
      if (consistencyPath.length === 0) return invalid();
      firstRoot = decodeHash(consistencyPath[0]);
      secondRoot = firstRoot ? Buffer.from(firstRoot) : null;
      offset = 1;
      if (!firstRoot || !secondRoot) return invalid();
    }

    for (; offset < consistencyPath.length; offset += 1) {
      if (second === 0) return invalid();
      const sibling = decodeHash(consistencyPath[offset]);
      if (!sibling) return invalid();
      if (first % 2 === 1 || first === second) {
        firstRoot = nodeHash(sibling, firstRoot);
        secondRoot = nodeHash(sibling, secondRoot);
        while (first !== 0 && first % 2 === 0) {
          first = Math.floor(first / 2);
          second = Math.floor(second / 2);
        }
      } else {
        secondRoot = nodeHash(secondRoot, sibling);
      }
      first = Math.floor(first / 2);
      second = Math.floor(second / 2);
      sibling.fill(0);
    }

    const verified = second === 0 && firstRoot.equals(oldRoot) && secondRoot.equals(newRoot);
    firstRoot.fill(0);
    secondRoot.fill(0);
    oldRoot.fill(0);
    newRoot.fill(0);
    return verified
      ? Object.freeze({ verified: true, oldTreeSize: oldCheckpoint.treeSize, newTreeSize: newCheckpoint.treeSize })
      : invalid();
  } catch {
    return invalid();
  }
}
