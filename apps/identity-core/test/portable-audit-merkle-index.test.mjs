import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  createPortableAuditMerkleIndex,
} from '../src/portable-audit-merkle-index.mjs';
import {
  merkleRoot, merkleInclusionPath, merkleConsistencyPath, toHex,
} from '../src/portable-audit-merkle-builder.mjs';

const tenantId = 'tenant-incremental-merkle-test';
function leaf(sequence) {
  return {
    version: 1, tenantId, receiptId: 'receipt-' + sequence,
    sequence, digest: sequence.toString(16).padStart(2, '0').repeat(32),
    createdAt: 1_800_000_000 + sequence,
  };
}
function fixture(initialSize = 0) {
  const nodes = new Map();
  let treeSize = initialSize;
  const index = createPortableAuditMerkleIndex({
    subtle: webcrypto.subtle,
    readNode: async (level, nodeIndex) => nodes.get(level + ':' + nodeIndex) ?? null,
    writeNodes: async (values, nextSize) => {
      for (const node of values) nodes.set(node.level + ':' + node.index, node.hash);
      treeSize = nextSize;
    },
    readSize: async () => treeSize,
  });
  return { index, nodes, get treeSize() { return treeSize; } };
}

test('incremental index roots match the canonical RFC6962 builder across uneven tree sizes', async () => {
  const fx = fixture();
  const leaves = [];
  for (let sequence = 1; sequence <= 64; sequence += 1) {
    const value = leaf(sequence);
    leaves.push(value);
    const appended = await fx.index.append(value);
    assert.equal(appended.treeSize, sequence);
    assert.equal(appended.rootHash, toHex(await merkleRoot(leaves)), 'tree size ' + sequence);
  }
});

test('incremental inclusion paths match the canonical builder for every leaf', async () => {
  const fx = fixture();
  const leaves = [];
  for (let sequence = 1; sequence <= 32; sequence += 1) {
    const value = leaf(sequence);
    leaves.push(value);
    await fx.index.append(value);
    for (let index = 0; index < leaves.length; index += 1) {
      assert.deepEqual(
        await fx.index.inclusionPath(leaves.length, index),
        await merkleInclusionPath(leaves, index),
        'tree size ' + leaves.length + ', leaf ' + index,
      );
    }
  }
});

test('incremental consistency paths match the canonical builder for every prior size', async () => {
  const fx = fixture();
  const leaves = [];
  for (let sequence = 1; sequence <= 32; sequence += 1) {
    leaves.push(leaf(sequence));
    await fx.index.append(leaves.at(-1));
    for (let oldSize = 1; oldSize <= leaves.length; oldSize += 1) {
      assert.deepEqual(
        await fx.index.consistencyPath(oldSize, leaves.length),
        await merkleConsistencyPath(oldSize, leaves),
        'old size ' + oldSize + ', new size ' + leaves.length,
      );
    }
  }
});

test('incremental index rejects gaps and invalid leaves without advancing durable size', async () => {
  const fx = fixture();
  await assert.rejects(() => fx.index.append(leaf(2)), /MERKLE_APPEND_INVALID/);
  await assert.rejects(() => fx.index.append({ ...leaf(1), version: 2 }), /MERKLE_APPEND_INVALID/);
  assert.equal(fx.treeSize, 0);
  await fx.index.append(leaf(1));
  await assert.rejects(() => fx.index.append({ ...leaf(2), digest: 'invalid' }), /MERKLE_APPEND_INVALID/);
  assert.equal(fx.treeSize, 1);
});


test('incremental index rejects an exhausted safe-integer tree size', async () => {
  const fx = fixture(Number.MAX_SAFE_INTEGER);
  await assert.rejects(
    () => fx.index.append({ ...leaf(Number.MAX_SAFE_INTEGER), sequence: Number.MAX_SAFE_INTEGER }),
    /MERKLE_APPEND_INVALID/,
  );
  assert.equal(fx.treeSize, Number.MAX_SAFE_INTEGER);
});
