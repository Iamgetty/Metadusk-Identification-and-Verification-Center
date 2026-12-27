import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { verifyPortableAuditMerkleInclusion } from '../src/portable-audit-merkle-proof.mjs';

const tenantId = 'tenant-merkle-test';
const nowSeconds = 1_800_000_000;
const keyId = 'dii-audit-merkle-test-key';

function hashLeaf(leaf) {
  const canonical = JSON.stringify([1, leaf.tenantId, leaf.receiptId, leaf.sequence, leaf.digest, leaf.createdAt]);
  return createHash('sha256').update(Buffer.from([0])).update(Buffer.from(canonical, 'utf8')).digest();
}
function hashNode(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}
function signedProof({ leaves, leafIndex = 0, path = [], overrides = {}, checkpointIssuedAt = nowSeconds }) {
  const pair = generateKeyPairSync('ed25519');
  const leafHashes = leaves.map(hashLeaf);
  const root = leaves.length === 1 ? leafHashes[0]
    : leaves.length === 2 ? hashNode(leafHashes[0], leafHashes[1])
      : hashNode(hashNode(leafHashes[0], leafHashes[1]), leafHashes[2]);
  const checkpoint = {
    version: 1,
    keyId,
    tenantId,
    treeSize: leaves.length,
    rootHash: root.toString('hex'),
    issuedAt: checkpointIssuedAt,
  };
  const payload = JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]);
  checkpoint.signature = sign(null, Buffer.from(payload, 'utf8'), pair.privateKey).toString('base64url');
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    receiptId: leaves[leafIndex].receiptId,
    digest: leaves[leafIndex].digest,
    proof: {
      checkpoint: { ...checkpoint, ...(overrides.checkpoint ?? {}) },
      leaf: { ...leaves[leafIndex], ...(overrides.leaf ?? {}) },
      leafIndex: overrides.leafIndex ?? leafIndex,
      inclusionPath: overrides.inclusionPath ?? path,
    },
  };
}
function leaf(sequence, receiptId, createdAt = nowSeconds - 100 + sequence) {
  return {
    version: 1, tenantId, receiptId, sequence,
    digest: (sequence.toString(16).padStart(2, '0')).repeat(32),
    createdAt,
  };
}

test('verifies a signed single-leaf audit checkpoint', () => {
  const event = leaf(1, 'receipt-one');
  const fx = signedProof({ leaves: [event] });
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, true);
  assert.equal(result.treeSize, 1);
  assert.equal(result.leafIndex, 0);
});

test('verifies an inclusion path for a two-leaf checkpoint', () => {
  const events = [leaf(1, 'receipt-one'), leaf(2, 'receipt-two')];
  const fx = signedProof({ leaves: events, leafIndex: 0, path: [hashLeaf(events[1]).toString('hex')] });
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, true);
  assert.equal(result.treeSize, 2);
});


test('verifies an odd-sized Merkle tree inclusion path', () => {
  const events = [leaf(1, 'receipt-one'), leaf(2, 'receipt-two'), leaf(3, 'receipt-three')];
  const leftSubtree = hashNode(hashLeaf(events[0]), hashLeaf(events[1]));
  const fx = signedProof({ leaves: events, leafIndex: 2, path: [leftSubtree.toString('hex')] });
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, true);
  assert.equal(result.treeSize, 3);
  assert.equal(result.leafIndex, 2);
});

test('rejects tampered paths, cross-tenant leaves, bad checkpoint signatures and future checkpoints', () => {
  const events = [leaf(1, 'receipt-one'), leaf(2, 'receipt-two')];
  const sibling = hashLeaf(events[1]).toString('hex');
  const cases = [
    { overrides: { inclusionPath: ['f'.repeat(64)] }, path: [sibling] },
    { overrides: { leaf: { tenantId: 'another-tenant' } }, path: [sibling] },
    { overrides: { checkpoint: { signature: 'A'.repeat(86) } }, path: [sibling] },
    { overrides: { checkpoint: { issuedAt: nowSeconds + 60 } }, path: [sibling] },
    { overrides: { leafIndex: 1 }, path: [sibling] },
  ];
  for (const item of cases) {
    const fx = signedProof({ leaves: events, path: item.path, overrides: item.overrides });
    const result = verifyPortableAuditMerkleInclusion({
      proof: fx.proof, publicKey: fx.publicKey, tenantId,
      receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
    });
    assert.equal(result.verified, false);
  }
});

test('verifies a checkpoint signed through the dedicated DII signer JWS interface', () => {
  const event = leaf(1, 'receipt-jws');
  const fx = signedProof({ leaves: [event] });
  const checkpoint = fx.proof.checkpoint;
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: checkpoint.keyId })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    version: checkpoint.version, keyId: checkpoint.keyId, tenantId: checkpoint.tenantId,
    treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt,
  })).toString('base64url');
  checkpoint.signature = sign(null, Buffer.from(header + '.' + claims), fx.privateKey).toString('base64url');
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, true);
});


test('rejects a checkpoint issued before its included audit receipt', () => {
  const event = leaf(1, 'receipt-before-checkpoint', nowSeconds - 10);
  const fx = signedProof({ leaves: [event], checkpointIssuedAt: nowSeconds - 20 });
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, false);
});

test('rejects an audit receipt leaf with a future creation timestamp', () => {
  const event = leaf(1, 'receipt-future-leaf', nowSeconds + 31);
  const fx = signedProof({ leaves: [event] });
  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, false);
});


test('rejects missing or invalid verifier clock input', () => {
  const event = leaf(1, 'receipt-invalid-clock');
  const fx = signedProof({ leaves: [event] });
  for (const invalidNow of [undefined, null, NaN, Infinity, 0, -1, '1800000000']) {
    const result = verifyPortableAuditMerkleInclusion({
      proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
      receiptId: fx.receiptId, digest: fx.digest, nowSeconds: invalidNow,
    });
    assert.equal(result.verified, false);
  }
});


test('verifies inclusion indices above the signed 32-bit integer range', () => {
  const event = leaf(1, 'receipt-large-tree');
  const fx = signedProof({ leaves: [event] });
  const treeSize = 2 ** 31 + 1;
  const inclusionPath = Array.from({ length: 32 }, (_, index) =>
    (index + 1).toString(16).padStart(2, '0').repeat(32));
  let root = hashLeaf(event);
  for (const siblingHex of inclusionPath) {
    root = hashNode(root, Buffer.from(siblingHex, 'hex'));
  }
  const checkpoint = fx.proof.checkpoint;
  checkpoint.treeSize = treeSize;
  checkpoint.rootHash = root.toString('hex');
  const payload = JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]);
  checkpoint.signature = sign(null, Buffer.from(payload, 'utf8'), fx.privateKey).toString('base64url');
  fx.proof.inclusionPath = inclusionPath;

  const result = verifyPortableAuditMerkleInclusion({
    proof: fx.proof, publicKey: fx.publicKey, expectedKeyId: keyId, tenantId,
    receiptId: fx.receiptId, digest: fx.digest, nowSeconds,
  });
  assert.equal(result.verified, true);
  assert.equal(result.treeSize, treeSize);
});
