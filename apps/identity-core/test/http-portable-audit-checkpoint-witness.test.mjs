import test from 'node:test';
import assert from 'node:assert/strict';
import { createHttpPortableAuditCheckpointWitness } from '../adapters/http-portable-audit-checkpoint-witness.mjs';

const env={
 IDENTITY_PORTABLE_AUDIT_WITNESS_URL:'https://witness.example',
 IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN:'x'.repeat(48),
};
function response(payload,status=200) {
 const bytes=Buffer.from(JSON.stringify(payload));
 return new Response(bytes,{status,headers:{'content-type':'application/json','content-length':String(bytes.length)}});
}
test('uses bounded HTTPS tenant-scoped calls and verifies witness readiness guarantees',async()=>{
 const calls=[];
 const adapter=createHttpPortableAuditCheckpointWitness({env,fetchImpl:async(url,options)=>{
  calls.push({url:String(url),options});
  if(String(url).endsWith('/health'))return response({ok:true,result:{status:'ready',atomicCompareAndSet:true,tenantIsolation:true,durable:true}});
  if(String(url).endsWith('/read'))return response({ok:true,result:null});
  return response({ok:true,result:{advanced:true,treeSize:1,rootHash:'a'.repeat(64)}});
 }});
 assert.equal(await adapter.healthCheck({tenantId:'tenant-a'}),true);
 assert.equal(await adapter.read({tenantId:'tenant-a'}),null);
 const result=await adapter.advance({tenantId:'tenant-a',expectedTreeSize:0,expectedRootHash:null,checkpoint:{treeSize:1},consistencyPath:[]});
 assert.equal(result.advanced,true);
 assert.equal(calls.length,3);
 assert.equal(calls[0].options.redirect,'error');
 assert.equal(calls[0].options.headers.authorization,'Bearer '+'x'.repeat(48));
 assert.equal(calls[1].options.body,JSON.stringify({tenantId:'tenant-a'}));
});
test('rejects unsafe endpoint configuration and invalid tenant scope',async()=>{
 assert.throws(()=>createHttpPortableAuditCheckpointWitness({env:{...env,IDENTITY_PORTABLE_AUDIT_WITNESS_URL:'http://witness.example'}}),/HTTPS/);
 const adapter=createHttpPortableAuditCheckpointWitness({env,fetchImpl:async()=>response({ok:true,result:null})});
 await assert.rejects(adapter.read({tenantId:'../other'}),/tenant-scoped/);
});
test('fails closed on invalid response envelopes',async()=>{
 const adapter=createHttpPortableAuditCheckpointWitness({env,fetchImpl:async()=>response({ok:false,result:null})});
 await assert.rejects(adapter.read({tenantId:'tenant-a'}),/invalid response envelope/);
});
