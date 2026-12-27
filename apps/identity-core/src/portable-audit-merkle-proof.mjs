import { createHash, verify as verifySignature } from 'node:crypto';

const HEX_32 = /^[a-f0-9]{64}$/;
const BASE64URL_64 = /^[A-Za-z0-9_-]{86}$/;

function invalid() {
  return Object.freeze({ verified: false, reason: 'invalid-proof' });
}

function hashNode(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}

function hashLeaf({ tenantId, receiptId, sequence, digest, createdAt }) {
  const canonical = JSON.stringify([1, tenantId, receiptId, sequence, digest, createdAt]);
  return createHash('sha256').update(Buffer.from([0])).update(Buffer.from(canonical, 'utf8')).digest();
}

function decodeHex(value) {
  if (typeof value !== 'string' || !HEX_32.test(value)) return null;
  return Buffer.from(value, 'hex');
}

/**
 * Verifies a signed RFC 6962-style Merkle inclusion proof for one audit event.
 * This proves inclusion under one signed checkpoint; it does NOT prove
 * append-only consistency between checkpoints or protect against rollback.
 */
export function verifyPortableAuditMerkleInclusion({
  proof,
  publicKey,
  expectedKeyId,
  tenantId,
  receiptId,
  digest,
  nowSeconds,
}) {
  try {
    if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 1) return invalid();
    const checkpoint = proof?.checkpoint;
    const leaf = proof?.leaf;
    if (!checkpoint || checkpoint.version !== 1 ||
        checkpoint.tenantId !== tenantId ||
        !Number.isSafeInteger(checkpoint.treeSize) || checkpoint.treeSize < 1 ||
        !HEX_32.test(checkpoint.rootHash ?? '') ||
        !Number.isSafeInteger(checkpoint.issuedAt) || checkpoint.issuedAt < 1 ||
        checkpoint.issuedAt > nowSeconds + 30 ||
        typeof checkpoint.keyId !== 'string' || checkpoint.keyId !== expectedKeyId ||
        !BASE64URL_64.test(checkpoint.signature ?? '') ||
        !leaf || leaf.version !== 1 || leaf.tenantId !== tenantId ||
        leaf.receiptId !== receiptId || leaf.digest !== digest ||
        !Number.isSafeInteger(leaf.sequence) || leaf.sequence < 1 ||
        leaf.sequence > checkpoint.treeSize ||
        !Number.isSafeInteger(leaf.createdAt) || leaf.createdAt < 1 ||
        leaf.createdAt > nowSeconds + 30 || checkpoint.issuedAt < leaf.createdAt ||
        proof.leafIndex !== leaf.sequence - 1 ||
        !Array.isArray(proof.inclusionPath) || proof.inclusionPath.length > 64) {
      return invalid();
    }
    const root = decodeHex(checkpoint.rootHash);
    const leafDigest = decodeHex(leaf.digest);
    if (!root || !leafDigest || !publicKey) return invalid();

    const checkpointPayload = JSON.stringify([
      checkpoint.version,
      checkpoint.keyId,
      checkpoint.tenantId,
      checkpoint.treeSize,
      checkpoint.rootHash,
      checkpoint.issuedAt,
    ]);
    const checkpointHeader = Buffer.from(JSON.stringify({
      alg: 'EdDSA', typ: 'JWT', kid: checkpoint.keyId,
    })).toString('base64url');
    const checkpointClaims = Buffer.from(JSON.stringify({
      version: checkpoint.version, keyId: checkpoint.keyId, tenantId: checkpoint.tenantId,
      treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt,
    })).toString('base64url');
    const checkpointSignature = Buffer.from(checkpoint.signature, 'base64url');
    if (checkpointSignature.length !== 64 ||
        (!verifySignature(null, Buffer.from(checkpointPayload, 'utf8'), publicKey, checkpointSignature) &&
         !verifySignature(null, Buffer.from(checkpointHeader + '.' + checkpointClaims, 'utf8'), publicKey, checkpointSignature))) {
      return invalid();
    }

    let hash = hashLeaf(leaf);
    let index = proof.leafIndex;
    let last = checkpoint.treeSize - 1;
    for (const siblingHex of proof.inclusionPath) {
      const sibling = decodeHex(siblingHex);
      if (!sibling || last === 0) return invalid();
      if (index % 2 === 1 || index === last) {
        hash = hashNode(sibling, hash);
        while (index !== 0 && index % 2 === 0) {
          index = Math.floor(index / 2);
          last = Math.floor(last / 2);
        }
      } else {
        hash = hashNode(hash, sibling);
      }
      index = Math.floor(index / 2);
      last = Math.floor(last / 2);
    }
    const verified = last === 0 && hash.equals(root);
    hash.fill(0);
    root.fill(0);
    leafDigest.fill(0);
    checkpointSignature.fill(0);
    return verified
      ? Object.freeze({
          verified: true,
          leafIndex: proof.leafIndex,
          treeSize: checkpoint.treeSize,
          rootHash: checkpoint.rootHash,
          checkpointIssuedAt: checkpoint.issuedAt,
        })
      : invalid();
  } catch {
    return invalid();
  }
}
