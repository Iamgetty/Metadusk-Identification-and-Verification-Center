import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';
import { DiiMasRegistrationService } from '../src/dii-mas-registration-service.mjs';
import { DiiMasRegistrationHttpAdapter } from '../src/dii-mas-registration-http-adapter.mjs';
const validRequest={contractVersion:'0.1',tenantId:'tenant-a',clientId:'client-a',principalType:'person',registrationRequestRef:'request-http-001',identity:{email:'alice@example.com',displayName:'Alice Example'}};
async function withServer(adapter,run){
 const server=createIdentityHttpServer({identityService:{async register(){throw Error('legacy route must not run')}},authenticationService:{},diiMasRegistrationHttpAdapter:adapter,logger(){}});
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
 try{await run('http://127.0.0.1:'+server.address().port)}finally{await new Promise((resolve,reject)=>server.close(e=>e?reject(e):resolve()))}
}
function makeChannel({expectedBody,caller,calls=[],capture}){
 return {
  async authenticateTransport(ctx){calls.push('transport');assert.equal(ctx.method,'POST');assert.equal(ctx.requestTarget,'/v1/mas/identities');return true},
  async signResponse({status,body,requestContext}){return {'content-type':'application/json; charset=utf-8','content-digest':'sha-256=:'+Buffer.from('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=').toString('base64')+':','x-dii-mas-correlation-id':'test-correlation-id-123456789012','signature-input':'sig1=(\"@status\");alg=\"ed25519\"','signature':'sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:'}},
  async verifySignedRequest({requestContext,rawBody}){calls.push('signature');if(capture){capture.rawBody=rawBody;capture.rawHeaders=requestContext.rawHeaders}assert.equal(requestContext.requestTarget,'/v1/mas/identities');assert.ok(Object.isFrozen(requestContext.rawHeaders));assert.ok(requestContext.rawHeaders.includes('content-type'));if(!rawBody.equals(expectedBody)){const e=Error('signature/digest mismatch');e.code='DII_SERVICE_AUTH_REQUIRED';e.status=401;throw e}return caller}
 };
}
test('route verifies exact raw bytes before credential-free registration',async()=>{
 let writes=0;const caller={async assertOperationAllowed(op){assert.equal(op,'dii.identity.register')}};
 const expectedBody=Buffer.from(JSON.stringify(validRequest)),calls=[],capture={};
 const registrationService=new DiiMasRegistrationService({registrationRepository:{async registerOrRecover(input){writes++;return{tenantId:input.tenantId,clientId:input.clientId,registrationRequestRef:input.registrationRequestRef,status:'created',principalRef:'p',subjectRef:'s'}}}});
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:makeChannel({expectedBody,caller,calls,capture}),registrationService});
 await withServer(adapter,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body:expectedBody});assert.equal(response.status,201);assert.equal((await response.json()).registration.status,'created')});
 assert.deepEqual(calls,['transport','signature']);assert.equal(writes,1);assert.ok(capture.rawBody.every(byte=>byte===0),'raw request bytes are cleared after processing');
});
test('altered raw bytes fail before repository access',async()=>{
 let writes=0;const caller={async assertOperationAllowed(){}},expectedBody=Buffer.from(JSON.stringify(validRequest));
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:makeChannel({expectedBody,caller}),registrationService:{async registerIdentity(){writes++;return{status:'created'}}}});
 await withServer(adapter,async url=>{const altered={...validRequest,identity:{...validRequest.identity,email:'attacker@example.com'}};const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(altered)});assert.equal(response.status,401)});
 assert.equal(writes,0);
});
test('credential fields are rejected after signature verification without repository access',async()=>{
 let writes=0;const caller={async assertOperationAllowed(){}},body={...validRequest,password:'must-not-enter-DII'},expectedBody=Buffer.from(JSON.stringify(body));
 const registrationService=new DiiMasRegistrationService({registrationRepository:{async registerOrRecover(input){writes++;return{tenantId:input.tenantId,clientId:input.clientId,registrationRequestRef:input.registrationRequestRef,status:'created',principalRef:'p',subjectRef:'s'}}}});
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:makeChannel({expectedBody,caller}),registrationService});
 await withServer(adapter,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body:expectedBody});assert.equal(response.status,400);assert.equal((await response.json()).error.code,'invalid_dii_registration_request')});
 assert.equal(writes,0);
});
test('unconfigured route remains 503',async()=>{
 await withServer(null,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(validRequest)});assert.equal(response.status,503)});
});

test('unsupported content type fails after transport preflight and before signature verification',async()=>{
 let signatureCalls=0;
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:{async authenticateTransport(){return true},async verifySignedRequest(){signatureCalls++;return{async assertOperationAllowed(){}}},async signResponse(){return{signature:'x','signature-input':'x','content-digest':'x','x-dii-mas-correlation-id':'x'}},async signResponse(){return{signature:'x','signature-input':'x','content-digest':'x','x-dii-mas-correlation-id':'x'}}},registrationService:{async registerIdentity(){throw Error('must not run')}}});
 await withServer(adapter,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'text/plain'},body:'{}'});assert.equal(response.status,415)});
 assert.equal(signatureCalls,0);
});
test('oversized body is rejected before signature verification',async()=>{
 let signatureCalls=0;
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:{async authenticateTransport(){return true},async verifySignedRequest(){signatureCalls++;return{async assertOperationAllowed(){}}},async signResponse(){return{signature:'x','signature-input':'x','content-digest':'x','x-dii-mas-correlation-id':'x'}}},registrationService:{async registerIdentity(){throw Error('must not run')}}});
 await withServer(adapter,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body:Buffer.alloc(16*1024+1,0x61)});assert.equal(response.status,413)});
 assert.equal(signatureCalls,0);
});
test('validly signed but malformed JSON is rejected before registration',async()=>{
 let registrationCalls=0;const caller={async assertOperationAllowed(){}},body=Buffer.from('{not-json');
 const adapter=new DiiMasRegistrationHttpAdapter({serviceChannel:makeChannel({expectedBody:body,caller}),registrationService:{async registerIdentity(){registrationCalls++;return{status:'created'}}}});
 await withServer(adapter,async url=>{const response=await fetch(url+'/v1/mas/identities',{method:'POST',headers:{'content-type':'application/json'},body});assert.equal(response.status,400)});
 assert.equal(registrationCalls,0);
});


test('first-party credential authority blocks legacy DII password registration, login and recovery routes',async()=>{
 const server=createIdentityHttpServer({
  identityService:{async register(){throw Error('legacy registration must not run')}},
  authenticationService:{async login(){throw Error('legacy password login must not run')}},
  accountSecurityService:{async requestPasswordReset(){throw Error('legacy recovery must not run')},async completePasswordReset(){throw Error('legacy recovery must not run')},async changePassword(){throw Error('legacy password change must not run')}},
  disableLegacyPasswordFlows:true,
  logger(){},
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
 try{
  const origin='http://127.0.0.1:'+server.address().port;
  for(const [path,body] of [
   ['/v1/identities',{email:'alice@example.com',password:'not-for-dii'}],
   ['/v1/sessions',{email:'alice@example.com',password:'not-for-dii'}],
   ['/v1/account/password',{currentPassword:'x',newPassword:'y'}],
   ['/v1/account-recovery/requests',{email:'alice@example.com'}],
   ['/v1/account-recovery/complete',{token:'opaque',newPassword:'y'}],
   ['/v1/account-deletion/cancel',{email:'alice@example.com',password:'not-for-dii'}],
  ]){
   const response=await fetch(origin+path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
   assert.equal(response.status,410,path);
   assert.equal((await response.json()).error.code,'credential_authority_moved',path);
  }
 }finally{await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()))}
});
