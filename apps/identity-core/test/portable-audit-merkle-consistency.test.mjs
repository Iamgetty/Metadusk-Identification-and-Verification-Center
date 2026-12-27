import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { verifyPortableAuditMerkleConsistency } from '../src/portable-audit-merkle-consistency.mjs';

const tenantId = 'tenant-consistency-test';
const keyId = 'dii-audit-consistency-key';
const nowSeconds = 1_800_000_000;

function hashLeaf(value) {
  return createHash('sha256').update(Buffer.from([0])).update(value).digest();
}
function hashNode(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}
function checkpoint(pair, treeSize, root) {
  const value = { version: 1, keyId, tenantId, treeSize, rootHash: root.toString('hex'), issuedAt: nowSeconds };
  const payload = JSON.stringify([value.version, value.keyId, value.tenantId, value.treeSize, value.rootHash, value.issuedAt]);
  return { ...value, signature: sign(null, Buffer.from(payload), pair.privateKey).toString('base64url') };
}
function fixture() {
  const pair = generateKeyPairSync('ed25519');
  const leaves = ['a', 'b', 'c'].map(value => hashLeaf(Buffer.from(value)));
  return {
    pair,
    publicKey: pair.publicKey,
    oldOne: checkpoint(pair, 1, leaves[0]),
    newTwo: checkpoint(pair, 2, hashNode(leaves[0], leaves[1])),
    oldTwo: checkpoint(pair, 2, hashNode(leaves[0], leaves[1])),
    newThree: checkpoint(pair, 3, hashNode(hashNode(leaves[0], leaves[1]), leaves[2])),
    leaves,
  };
}
function verify(fx, oldCheckpoint, newCheckpoint, consistencyPath) {
  return verifyPortableAuditMerkleConsistency({
    oldCheckpoint, newCheckpoint, consistencyPath, publicKey: fx.publicKey,
    expectedKeyId: keyId, tenantId, nowSeconds,
  });
}

test('verifies consistency when one leaf is appended', () => {
  const fx = fixture();
  assert.equal(verify(fx, fx.oldOne, fx.newTwo, [fx.leaves[1].toString('hex')]).verified, true);
});

test('verifies consistency when a two-leaf tree is extended to three leaves', () => {
  const fx = fixture();
  assert.equal(verify(fx, fx.oldTwo, fx.newThree, [fx.leaves[2].toString('hex')]).verified, true);
});

test('verifies identical checkpoints only with an empty proof', () => {
  const fx = fixture();
  assert.equal(verify(fx, fx.oldTwo, fx.oldTwo, []).verified, true);
  assert.equal(verify(fx, fx.oldTwo, fx.oldTwo, [fx.leaves[0].toString('hex')]).verified, false);
});

test('rejects tampering, rollback, cross-tenant checkpoints and invalid signatures', () => {
  const fx = fixture();
  assert.equal(verify(fx, fx.oldOne, fx.newTwo, ['f'.repeat(64)]).verified, false);
  assert.equal(verify(fx, fx.newTwo, fx.oldOne, [fx.leaves[1].toString('hex')]).verified, false);
  assert.equal(verify(fx, fx.oldOne, { ...fx.newTwo, tenantId: 'other-tenant' }, [fx.leaves[1].toString('hex')]).verified, false);
  assert.equal(verify(fx, fx.oldOne, { ...fx.newTwo, signature: 'A'.repeat(86) }, [fx.leaves[1].toString('hex')]).verified, false);
});

test('verifies JWS-signed checkpoints for append-only consistency', () => {
  const fx = fixture();
  const makeJws = value => {
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: value.keyId })).toString('base64url');
    const claims = Buffer.from(JSON.stringify({
      version: value.version, keyId: value.keyId, tenantId: value.tenantId,
      treeSize: value.treeSize, rootHash: value.rootHash, issuedAt: value.issuedAt,
    })).toString('base64url');
    return sign(null, Buffer.from(header + '.' + claims), fx.pair.privateKey).toString('base64url');
  };
  const oldCheckpoint = { ...fx.oldOne, signature: makeJws(fx.oldOne) };
  const newCheckpoint = { ...fx.newTwo, signature: makeJws(fx.newTwo) };
  assert.equal(verify(fx, oldCheckpoint, newCheckpoint, [fx.leaves[1].toString('hex')]).verified, true);
});


test('rejects a newer tree checkpoint issued before the prior checkpoint', () => {
  const fx = fixture();
  const regressed = checkpoint(fx.pair, 3, hashNode(hashNode(fx.leaves[0], fx.leaves[1]), fx.leaves[2]));
  regressed.issuedAt = nowSeconds - 1;
  const payload = JSON.stringify([
    regressed.version, regressed.keyId, regressed.tenantId,
    regressed.treeSize, regressed.rootHash, regressed.issuedAt,
  ]);
  regressed.signature = sign(null, Buffer.from(payload), fx.pair.privateKey).toString('base64url');
  assert.equal(verify(fx, fx.oldTwo, regressed, [fx.leaves[2].toString('hex')]).verified, false);
});


test('rejects missing or invalid verifier clock input', () => {
  const fx = fixture();
  for (const invalidNow of [undefined, null, NaN, Infinity, 0, -1, '1800000000']) {
    const result = verifyPortableAuditMerkleConsistency({
      oldCheckpoint: fx.oldOne, newCheckpoint: fx.newTwo,
      consistencyPath: [fx.leaves[1].toString('hex')], publicKey: fx.publicKey,
      expectedKeyId: keyId, tenantId, nowSeconds: invalidNow,
    });
    assert.equal(result.verified, false);
  }
});
