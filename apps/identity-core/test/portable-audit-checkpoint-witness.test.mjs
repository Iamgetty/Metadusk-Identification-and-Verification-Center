import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createPortableAuditCheckpointWitness } from '../src/portable-audit-checkpoint-witness.mjs';

const tenantId = 'tenant-witness-test';
const keyId = 'witness-key';
const now = 1_800_000_000_000;
const leafHash = value => createHash('sha256').update(Buffer.from([0])).update(Buffer.from(value)).digest();
const nodeHash = (a,b) => createHash('sha256').update(Buffer.from([1])).update(a).update(b).digest();

function signedCheckpoint(pair, treeSize, rootHash) {
  const checkpoint = { version:1, keyId, tenantId, treeSize, rootHash:rootHash.toString('hex'), issuedAt:Math.floor(now/1000) };
  const payload = JSON.stringify([checkpoint.version,checkpoint.keyId,checkpoint.tenantId,checkpoint.treeSize,checkpoint.rootHash,checkpoint.issuedAt]);
  return { ...checkpoint, signature:sign(null,Buffer.from(payload),pair.privateKey).toString('base64url') };
}
function setup() {
  const pair = generateKeyPairSync('ed25519');
  const leaves = ['a','b','c'].map(leafHash);
  let stored = null;
  let casCalls = 0;
  const witness = {
    read: async ({tenantId: requested}) => requested === tenantId ? stored : null,
    advance: async ({tenantId: requested,expectedTreeSize,expectedRootHash,checkpoint}) => {
      if (requested !== tenantId || (stored?.treeSize ?? 0) !== expectedTreeSize ||
          (stored?.rootHash ?? null) !== expectedRootHash) return { advanced:false };
      stored = checkpoint;
      casCalls += 1;
      return { advanced:true,treeSize:checkpoint.treeSize,rootHash:checkpoint.rootHash };
    },
  };
  const service = createPortableAuditCheckpointWitness({ witness, trustedKeys:new Map([[keyId,pair.publicKey]]), clock:()=>now });
  return { service, pair, leaves, getStored:()=>stored, getCasCalls:()=>casCalls };
}

test('bootstraps a first signed checkpoint and monotonically advances it', async () => {
  const fx = setup();
  const first = signedCheckpoint(fx.pair,1,fx.leaves[0]);
  const accepted = await fx.service.verifyAndAdvance({tenantId,checkpoint:first,consistencyPath:[]});
  assert.equal(accepted.appendOnlyVerified,true);
  const second = signedCheckpoint(fx.pair,2,nodeHash(fx.leaves[0],fx.leaves[1]));
  const next = await fx.service.verifyAndAdvance({tenantId,checkpoint:second,consistencyPath:[fx.leaves[1].toString('hex')]});
  assert.equal(next.treeSize,2);
  assert.equal(fx.getStored().rootHash,second.rootHash);
  assert.equal(fx.getCasCalls(),2);
});

test('rejects rollback, same-size fork, invalid consistency and cross-tenant witness', async () => {
  const fx = setup();
  const first = signedCheckpoint(fx.pair,1,fx.leaves[0]);
  await fx.service.verifyAndAdvance({tenantId,checkpoint:first,consistencyPath:[]});
  const smaller = signedCheckpoint(fx.pair,1,fx.leaves[1]);
  await assert.rejects(fx.service.verifyAndAdvance({tenantId,checkpoint:smaller,consistencyPath:[]}), {code:'PORTABLE_AUDIT_ROLLBACK_DETECTED'});
  const badExtension = signedCheckpoint(fx.pair,2,nodeHash(fx.leaves[0],fx.leaves[1]));
  await assert.rejects(fx.service.verifyAndAdvance({tenantId,checkpoint:badExtension,consistencyPath:['f'.repeat(64)]}), {code:'PORTABLE_AUDIT_CONSISTENCY_FAILED'});
  const wrongTenant = { ...first, tenantId:'other-tenant' };
  await assert.rejects(fx.service.verifyAndAdvance({tenantId,checkpoint:wrongTenant,consistencyPath:[]}), {code:'PORTABLE_AUDIT_WITNESS_INVALID'});
});

test('fails closed when witness compare-and-set loses a race', async () => {
  const fx = setup();
  const first = signedCheckpoint(fx.pair,1,fx.leaves[0]);
  const witness = {
    read: async () => null,
    advance: async () => ({advanced:false}),
  };
  const service = createPortableAuditCheckpointWitness({witness,trustedKeys:new Map([[keyId,fx.pair.publicKey]]),clock:()=>now});
  await assert.rejects(service.verifyAndAdvance({tenantId,checkpoint:first,consistencyPath:[]}), {code:'PORTABLE_AUDIT_WITNESS_CAS_FAILED'});
});
