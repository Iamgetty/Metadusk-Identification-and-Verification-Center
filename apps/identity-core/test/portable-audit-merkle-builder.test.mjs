import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { merkleRoot, merkleInclusionPath, merkleConsistencyPath, toHex } from '../src/portable-audit-merkle-builder.mjs';
import { verifyPortableAuditMerkleInclusion } from '../src/portable-audit-merkle-proof.mjs';
import { verifyPortableAuditMerkleConsistency } from '../src/portable-audit-merkle-consistency.mjs';

const tenantId = 'tenant-merkle-builder-test';
const keyId = 'dii-audit-builder-test-key';
const nowSeconds = Math.floor(Date.now() / 1000);
const pair = generateKeyPairSync('ed25519');

function leaf(sequence) {
  return {
    version: 1, tenantId, receiptId: 'receipt-' + sequence,
    sequence, digest: String(sequence.toString(16)).padStart(2, '0').repeat(32),
    createdAt: nowSeconds - 100 + sequence,
  };
}
function checkpoint(treeSize, rootHash) {
  const value = { version: 1, keyId, tenantId, treeSize, rootHash, issuedAt: nowSeconds };
  const payload = JSON.stringify([
    value.version, value.keyId, value.tenantId, value.treeSize, value.rootHash, value.issuedAt,
  ]);
  return { ...value, signature: sign(null, Buffer.from(payload), pair.privateKey).toString('base64url') };
}

test('builds valid inclusion paths for every leaf in trees of sizes one through eight', async () => {
  for (let size = 1; size <= 8; size += 1) {
    const leaves = Array.from({ length: size }, (_, index) => leaf(index + 1));
    const rootHash = toHex(await merkleRoot(leaves));
    const signed = checkpoint(size, rootHash);
    for (let index = 0; index < size; index += 1) {
      const inclusionPath = await merkleInclusionPath(leaves, index);
      const result = verifyPortableAuditMerkleInclusion({
        proof: {
          checkpoint: signed, leaf: leaves[index], leafIndex: index, inclusionPath,
        },
        publicKey: pair.publicKey, expectedKeyId: keyId, tenantId,
        receiptId: leaves[index].receiptId, digest: leaves[index].digest, nowSeconds,
      });
      assert.equal(result.verified, true, `tree size ${size}, leaf ${index}`);
    }
  }
});

test('builds valid append-only consistency paths for every prior size', async () => {
  for (let size = 1; size <= 8; size += 1) {
    const leaves = Array.from({ length: size }, (_, index) => leaf(index + 1));
    const newCheckpoint = checkpoint(size, toHex(await merkleRoot(leaves)));
    for (let oldSize = 1; oldSize <= size; oldSize += 1) {
      const oldLeaves = leaves.slice(0, oldSize);
      const oldCheckpoint = checkpoint(oldSize, toHex(await merkleRoot(oldLeaves)));
      const consistencyPath = await merkleConsistencyPath(oldSize, leaves);
      const result = verifyPortableAuditMerkleConsistency({
        oldCheckpoint, newCheckpoint, consistencyPath, publicKey: pair.publicKey,
        expectedKeyId: keyId, tenantId, nowSeconds,
      });
      assert.equal(result.verified, true, `old size ${oldSize}, new size ${size}`);
    }
  }
});
