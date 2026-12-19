import test from 'node:test';
import assert from 'node:assert/strict';
import {
  digestDiiWitnessCheckpoint,
  qualifyDiiWitnessAdvance,
} from '../src/dii-witness-checkpoint-contract.mjs';

function checkpoint(overrides = {}) {
  const value = {
    tenantId: 'tenant-witness-test',
    treeSize: 4,
    rootHash: 'a'.repeat(64),
    witnessedAt: 1_797_600_000,
    previousCheckpointDigest: null,
    ...overrides,
  };
  value.checkpointDigest = digestDiiWitnessCheckpoint(value);
  return value;
}

test('accepts a valid genesis witness checkpoint', () => {
  const candidate = checkpoint();
  assert.equal(qualifyDiiWitnessAdvance(null, candidate).decision, 'ACCEPT_GENESIS');
});

test('accepts an advancing checkpoint linked to the previous digest', () => {
  const previous = checkpoint();
  const candidate = checkpoint({
    treeSize: 5,
    rootHash: 'b'.repeat(64),
    witnessedAt: previous.witnessedAt + 1,
    previousCheckpointDigest: previous.checkpointDigest,
  });
  assert.equal(qualifyDiiWitnessAdvance(previous, candidate).decision, 'ACCEPT_ADVANCE');
});

test('rejects rollback to a smaller audit tree', () => {
  const previous = checkpoint({ treeSize: 5 });
  const candidate = checkpoint({
    treeSize: 4,
    previousCheckpointDigest: previous.checkpointDigest,
  });
  assert.throws(() => qualifyDiiWitnessAdvance(previous, candidate),
    /DII_WITNESS_ROLLBACK_REJECTED/);
});

test('rejects a same-size checkpoint with a different root', () => {
  const previous = checkpoint();
  const candidate = checkpoint({ rootHash: 'c'.repeat(64) });
  assert.throws(() => qualifyDiiWitnessAdvance(previous, candidate),
    /DII_WITNESS_EQUAL_SIZE_CONFLICT/);
});

test('rejects a broken checkpoint chain link', () => {
  const previous = checkpoint();
  const candidate = checkpoint({
    treeSize: 5,
    rootHash: 'd'.repeat(64),
    previousCheckpointDigest: 'e'.repeat(64),
  });
  assert.throws(() => qualifyDiiWitnessAdvance(previous, candidate),
    /DII_WITNESS_CHAIN_LINK_INVALID/);
});

test('rejects tampering with the checkpoint digest', () => {
  const candidate = checkpoint();
  candidate.rootHash = 'f'.repeat(64);
  assert.throws(() => qualifyDiiWitnessAdvance(null, candidate),
    /DII_WITNESS_CHECKPOINT_DIGEST_INVALID/);
});
