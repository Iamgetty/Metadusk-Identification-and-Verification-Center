import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, createHash } from 'node:crypto';
import { signAsRFC9421ToRequestOrResponse, parseRFC9421RequestOrResponse, verifyRFC9421Signature, verifyRFC9530DigestHeader } from '@misskey-dev/node-http-message-signatures';
import { createDiiMasNodeServiceChannel } from '../src/dii-mas-node-service-channel.mjs';

const requestComponents=['@method','@authority','@path','content-type','content-digest','x-dii-mas-correlation-id'];
function digest(body){return 'sha-256=:'+createHash('sha256').update(body).digest('base64')+':'}
function rawHeaders(headers){return Object.entries(headers).flatMap(([k,v])=>[k,v])}
function fixture({diiSigningKeyProvider}={}){
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const replay=[];
 const operationAuthorizations=[];
 const channel=createDiiMasNodeServiceChannel({
  expectedAuthority:'dii.internal',
  resolvePeerCertificate:async value=>({active:value.fingerprint256==='MAS-CERT',serviceIdentity:'mas'}),
  resolveMasPublicKey:async ({keyId})=>keyId==='mas-key'?{active:true,serviceIdentity:'mas',publicKey:mas.publicKey}:null,
  replayLedger:{async consume(entry){replay.push(entry);return true}},
  diiSigningKeyProvider:diiSigningKeyProvider??(async()=>({active:true,keyId:'dii-key',privateKey:dii.privateKey})),
  authorizeOperation:async command=>{operationAuthorizations.push(command);return true},
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
 });
 return {mas,dii,channel,replay,operationAuthorizations};
}
function context(headers,requestTarget='/v1/mas/identities'){
 return {
  method:'POST',requestTarget,authority:'dii.internal',headers,
  rawHeaders:Object.freeze(rawHeaders(headers)),
  transport:{encrypted:true,authorized:true,peerCertificate:{fingerprint256:'MAS-CERT',raw:Buffer.from('cert'),subjectaltname:'DNS:mas.internal'}},
 };
}
async function signedRequest(mas,body,path='/v1/mas/identities'){
 const correlation='abcdefghijklmnopqrstuvwx12345678';
 const headers={'host':'dii.internal','content-type':'application/json','content-digest':digest(body),'x-dii-mas-correlation-id':correlation};
 const request={method:'POST',url:'https://dii.internal'+path,headers,body};
 const created=Math.floor(Date.now()/1000);
 await signAsRFC9421ToRequestOrResponse(request,{mas:{
  key:{keyId:'mas-key',algorithm:{name:'Ed25519'},signatureAlgorithm:'ed25519',
   signer:async({signingString})=>cryptoSign(null,Buffer.from(signingString,'utf8'),mas.privateKey)},
  identifiers:requestComponents,created,expiresAfter:60,nonce:'abcdefghijklmnopqrstuvwx12345678',
 }},{scheme:'https'});
 const normalized={};for(const [k,v] of Object.entries(headers))normalized[k.toLowerCase()]=v;
 for(const [k,v] of Object.entries(headers))if(k.toLowerCase()==='signature'||k.toLowerCase()==='signature-input')normalized[k.toLowerCase()]=v;
 const requestContext=context(normalized,path);
 requestContext.rawHeaders=Object.freeze(rawHeaders(normalized));
 return {requestContext,body,correlation};
}

test('DII service channel verifies exact MAS request bytes and consumes replay nonce',async()=>{
 const {mas,channel,replay,operationAuthorizations}=fixture(),body=Buffer.from(JSON.stringify({tenantId:'tenant-a'}));
 const signed=await signedRequest(mas,body);
 const caller=await channel.verifySignedRequest({requestContext:signed.requestContext,rawBody:body});
 await caller.assertOperationAllowed('dii.identity.register',{tenantId:'tenant-a',clientId:'client-a',principalType:'person'});
 await assert.rejects(caller.assertOperationAllowed('dii.other.operation',{tenantId:'tenant-a',clientId:'client-a',principalType:'person'}),/not authorized/);
 assert.equal(operationAuthorizations.length,1);
 assert.deepEqual(operationAuthorizations[0],{serviceIdentity:'mas',operation:'dii.identity.register',tenantId:'tenant-a',clientId:'client-a',principalType:'person'});
 assert.equal(replay.length,1);
 assert.equal(replay[0].scope,'dii.mas.registration');
});

test('DII service channel rejects unscoped and denied tenant/client operations',async()=>{
 const {mas,channel}=fixture(),body=Buffer.from('{}');
 const signed=await signedRequest(mas,body);
 const caller=await channel.verifySignedRequest({requestContext:signed.requestContext,rawBody:body});
 await assert.rejects(caller.assertOperationAllowed('dii.identity.register'),/tenant and client scope/);
});

test('DII service channel rejects a missing or untrusted mTLS peer',async()=>{
 const {channel}=fixture();
 const body=Buffer.from('{}');
 await assert.rejects(channel.verifySignedRequest({requestContext:{...context({}),transport:{encrypted:false,authorized:false}},rawBody:body}),/authorized MAS mTLS peer/);
});

test('DII signs exact response bytes and echoes the signed request correlation',async()=>{
 const {mas,dii,channel}=fixture(),body=Buffer.from('{"registration":{"status":"created"}}');
 const signed=await signedRequest(mas,Buffer.from('{}'));
 const headers=await channel.signResponse({requestContext:signed.requestContext,status:201,body});
 assert.equal(headers['x-dii-mas-correlation-id'],signed.correlation);
 assert.match(headers['content-digest'],/^sha-256=:/);
 assert.equal(typeof headers['signature-input'],'string');
 assert.equal(typeof headers.signature,'string');
 const request={method:'POST',url:'https://dii.internal/v1/mas/identities',headers:signed.requestContext.headers,rawHeaders:[...signed.requestContext.rawHeaders],body:Buffer.alloc(0)};
 const response={req:request,statusCode:201,headers,body};
 assert.equal(await verifyRFC9530DigestHeader(response,body,{algorithms:['sha-256'],verifyAll:true}),true);
 const parsed=parseRFC9421RequestOrResponse(response);
 for(const component of ['"@method";req:','"@authority";req:','"@path";req:','"content-digest";req:','"x-dii-mas-correlation-id";req:']) {
  assert.ok(parsed.value[0][1].base.includes(component),'response signature must bind original request components');
 }
 assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
  verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),dii.publicKey,signature)}),true);
});

test('DII service channel authorizes subject resolution on its own replay scope',async()=>{
 const {mas,channel,replay,operationAuthorizations}=fixture();
 const body=Buffer.from(JSON.stringify({
  contractVersion:'0.1',tenantId:'tenant-a',principalType:'person',
  principalRef:'mdi_identity_a',clientId:'mdi_app_a',
 }));
 const signed=await signedRequest(mas,body,'/v1/mas/subjects/resolve');
 const caller=await channel.verifySignedRequest({requestContext:signed.requestContext,rawBody:body});
 await caller.assertOperationAllowed('dii.identity.resolve',{
  tenantId:'tenant-a',principalType:'person',principalRef:'mdi_identity_a',clientId:'mdi_app_a',
 });
 assert.deepEqual(operationAuthorizations[0],{
  serviceIdentity:'mas',operation:'dii.identity.resolve',tenantId:'tenant-a',
  principalType:'person',principalRef:'mdi_identity_a',clientId:'mdi_app_a',
 });
 assert.equal(replay[0].scope,'dii.mas.subject-resolution');
});

test('DII service channel authorizes subject-reference status on a separate replay scope',async()=>{
 const {mas,channel,replay,operationAuthorizations}=fixture();
 const body=Buffer.from(JSON.stringify({
  contractVersion:'0.1',tenantId:'tenant-a',subjectRef:'dii-subject-reference-00000001',clientId:'mdi_app_a',
 }));
 const signed=await signedRequest(mas,body,'/v1/mas/subjects/status');
 const caller=await channel.verifySignedRequest({requestContext:signed.requestContext,rawBody:body});
 await caller.assertOperationAllowed('dii.identity.resolve_subject_reference',{
  tenantId:'tenant-a',subjectRef:'dii-subject-reference-00000001',clientId:'mdi_app_a',
 });
 assert.deepEqual(operationAuthorizations[0],{
  serviceIdentity:'mas',operation:'dii.identity.resolve_subject_reference',tenantId:'tenant-a',
  subjectRef:'dii-subject-reference-00000001',clientId:'mdi_app_a',
 });
 assert.equal(replay[0].scope,'dii.mas.subject-reference-status');
});

test('DII response channel signs through a KMS callback without exporting private-key bytes',async()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const signerInputs=[];
 const channel=createDiiMasNodeServiceChannel({
  expectedAuthority:'dii.internal',
  resolvePeerCertificate:async value=>({active:value.fingerprint256==='MAS-CERT',serviceIdentity:'mas'}),
  resolveMasPublicKey:async ({keyId})=>keyId==='mas-key'?{active:true,serviceIdentity:'mas',publicKey:mas.publicKey}:null,
  replayLedger:{async consume(){return true}},
  diiSigningKeyProvider:async()=>({
   active:true,keyId:'dii-kms-response-key',
   async sign(bytes){signerInputs.push(Buffer.from(bytes));return cryptoSign(null,Buffer.from(bytes),dii.privateKey);}
  }),
  authorizeOperation:async()=>true,
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
 });
 const body=Buffer.from(JSON.stringify({contractVersion:'0.1',tenantId:'tenant-a'}));
 const signed=await signedRequest(mas,body,'/v1/mas/subjects/status');
 const responseBody=Buffer.from(JSON.stringify({subjectReference:{
  contractVersion:'0.1',tenantId:'tenant-a',clientId:'client-a',status:'active',
  subjectRef:'dii-subject-reference-00000001',
 }}));
 const headers=await channel.signResponse({requestContext:signed.requestContext,status:200,body:responseBody});
 const request={method:'POST',url:'https://dii.internal/v1/mas/subjects/status',
  headers:{...signed.requestContext.headers},body:Buffer.alloc(0)};
 const response={req:request,statusCode:200,headers,body:responseBody};
 const parsed=parseRFC9421RequestOrResponse(response,{requiredComponents:{rfc9421:[
  '@status','content-type','content-digest','x-dii-mas-correlation-id',
  ['@method',new Map([['req',true]])],['@authority',new Map([['req',true]])],
  ['@path',new Map([['req',true]])],['content-digest',new Map([['req',true]])],
  ['x-dii-mas-correlation-id',new Map([['req',true]])],
 ]}});
 assert.equal(await verifyRFC9530DigestHeader(response,responseBody,{algorithms:['sha-256'],verifyAll:true}),true);
 assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
  verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),dii.publicKey,signature)}),true);
 assert.equal(signerInputs.length,1);
 assert.equal(signerInputs[0] instanceof Buffer,true);
});
