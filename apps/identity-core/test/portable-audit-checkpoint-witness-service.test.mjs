import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createPortableAuditCheckpointWitness } from '../src/portable-audit-checkpoint-witness.mjs';

const tenantId='tenant-witness-test', keyId='witness-key', now=1_800_000_000_000;
const leafHash=v=>createHash('sha256').update(Buffer.from([0])).update(Buffer.from(v)).digest();
const nodeHash=(a,b)=>createHash('sha256').update(Buffer.from([1])).update(a).update(b).digest();
function checkpoint(pair,size,root) {
 const c={version:1,keyId,tenantId,treeSize:size,rootHash:root.toString('hex'),issuedAt:Math.floor(now/1000)};
 const payload=JSON.stringify([c.version,c.keyId,c.tenantId,c.treeSize,c.rootHash,c.issuedAt]);
 return {...c,signature:sign(null,Buffer.from(payload),pair.privateKey).toString('base64url')};
}
function setup() {
 const pair=generateKeyPairSync('ed25519'), leaves=['a','b','c'].map(leafHash);
 let stored=null,calls=0;
 const witness={
  read:async({tenantId:t})=>t===tenantId?stored:null,
  advance:async({tenantId:t,expectedTreeSize,expectedRootHash,checkpoint:c})=>{
   if(t!==tenantId||(stored?.treeSize??0)!==expectedTreeSize||(stored?.rootHash??null)!==expectedRootHash)return {advanced:false};
   stored=c;calls++;return {advanced:true,treeSize:c.treeSize,rootHash:c.rootHash};
  },
 };
 return {pair,leaves,witness,service:createPortableAuditCheckpointWitness({witness,trustedKeys:new Map([[keyId,pair.publicKey]]),clock:()=>now}),stored:()=>stored,calls:()=>calls};
}
test('bootstraps signed checkpoint and advances monotonically',async()=>{
 const f=setup(),one=checkpoint(f.pair,1,f.leaves[0]);
 assert.equal((await f.service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]})).appendOnlyVerified,true);
 const two=checkpoint(f.pair,2,nodeHash(f.leaves[0],f.leaves[1]));
 assert.equal((await f.service.verifyAndAdvance({tenantId,checkpoint:two,consistencyPath:[f.leaves[1].toString('hex')]})).treeSize,2);
 assert.equal(f.stored().rootHash,two.rootHash);assert.equal(f.calls(),2);
});
test('rejects rollback, fork, invalid proof and cross-tenant checkpoint',async()=>{
 const f=setup(),one=checkpoint(f.pair,1,f.leaves[0]);
 await f.service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]});
 await assert.rejects(f.service.verifyAndAdvance({tenantId,checkpoint:checkpoint(f.pair,1,f.leaves[1]),consistencyPath:[]}),{code:'PORTABLE_AUDIT_ROLLBACK_DETECTED'});
 const two=checkpoint(f.pair,2,nodeHash(f.leaves[0],f.leaves[1]));
 await assert.rejects(f.service.verifyAndAdvance({tenantId,checkpoint:two,consistencyPath:['f'.repeat(64)]}),{code:'PORTABLE_AUDIT_CONSISTENCY_FAILED'});
 await assert.rejects(f.service.verifyAndAdvance({tenantId,checkpoint:{...one,tenantId:'other'},consistencyPath:[]}),{code:'PORTABLE_AUDIT_WITNESS_INVALID'});
});
test('fails closed when atomic witness compare-and-set loses a race',async()=>{
 const f=setup(),witness={read:async()=>null,advance:async()=>({advanced:false})};
 const service=createPortableAuditCheckpointWitness({witness,trustedKeys:new Map([[keyId,f.pair.publicKey]]),clock:()=>now});
 await assert.rejects(service.verifyAndAdvance({tenantId,checkpoint:checkpoint(f.pair,1,f.leaves[0]),consistencyPath:[]}),{code:'PORTABLE_AUDIT_WITNESS_CAS_FAILED'});
});

test('treats a retry of an already witnessed checkpoint as an idempotent no-op',async()=>{
 const f=setup(),one=checkpoint(f.pair,1,f.leaves[0]);
 await f.service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]});
 const repeated=await f.service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]});
 assert.equal(repeated.verified,true);
 assert.equal(repeated.appendOnlyVerified,true);
 assert.equal(repeated.rollbackResistant,true);
 assert.equal(repeated.treeSize,1);
 assert.equal(f.calls(),1);
});
test('accepts a retry after another request wins the identical checkpoint CAS',async()=>{
 const f=setup(),one=checkpoint(f.pair,1,f.leaves[0]);
 let stored=null,advanceCalls=0;
 const racingWitness={
  read:async()=>stored,
  advance:async({checkpoint:c})=>{
   advanceCalls++;
   stored=c;
   return {advanced:false};
  },
 };
 const service=createPortableAuditCheckpointWitness({
  witness:racingWitness,trustedKeys:new Map([[keyId,f.pair.publicKey]]),clock:()=>now,
 });
 await assert.rejects(service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]}),
  {code:'PORTABLE_AUDIT_WITNESS_CAS_FAILED'});
 const retried=await service.verifyAndAdvance({tenantId,checkpoint:one,consistencyPath:[]});
 assert.equal(retried.appendOnlyVerified,true);
 assert.equal(advanceCalls,1);
});
