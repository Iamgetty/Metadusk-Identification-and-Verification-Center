import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiMasRegistrationHttpAdapter } from '../src/dii-mas-registration-http-adapter.mjs';
const caller={async assertOperationAllowed(){}};
const channel={async authenticateTransport(){return true},async verifySignedRequest(){return caller},async signResponse(){return{signature:'sig','signature-input':'input','content-digest':'digest','x-dii-mas-correlation-id':'correlation'}}};
test('adapter requires explicit two-phase service-channel and registration ports',()=>{
 assert.throws(()=>new DiiMasRegistrationHttpAdapter({serviceChannel:{authenticateTransport(){}}}),/registration service/);
 assert.throws(()=>new DiiMasRegistrationHttpAdapter({registrationService:{registerIdentity(){}},serviceChannel:{authenticateTransport(){}}}),/complete authenticated/);
});
test('adapter fails closed when transport preflight fails',async()=>{
 const a=new DiiMasRegistrationHttpAdapter({serviceChannel:{async authenticateTransport(){return false},async verifySignedRequest(){throw Error('must not run')},async signResponse(){return{}}},registrationService:{async registerIdentity(){throw Error('must not run')}}});
 await assert.rejects(a.authenticateTransport({}),e=>e.code==='DII_SERVICE_AUTH_REQUIRED');
});
test('adapter requires raw bytes and a verified trusted caller',async()=>{
 const a=new DiiMasRegistrationHttpAdapter({serviceChannel:channel,registrationService:{async registerIdentity(){}}});
 await assert.rejects(a.verifySignedRequest({rawBody:'{}'}),/raw request body/);
 const b=new DiiMasRegistrationHttpAdapter({serviceChannel:{...channel,async verifySignedRequest(){return null},async signResponse(){return{}}},registrationService:{async registerIdentity(){}}});
 await assert.rejects(b.verifySignedRequest({rawBody:Buffer.from('{}')}),e=>e.code==='DII_SERVICE_AUTH_REQUIRED');
});
test('adapter passes the exact raw buffer to the injected signature verifier',async()=>{
 let received; const a=new DiiMasRegistrationHttpAdapter({serviceChannel:{...channel,async verifySignedRequest(input){received=input.rawBody;return caller},async signResponse(){return{}}},registrationService:{async registerIdentity(){}}});
 const rawBody=Buffer.from('{"signed":true}');
 assert.equal(await a.verifySignedRequest({requestContext:{requestTarget:'/v1/mas/identities'},rawBody}),caller);
 assert.equal(received,rawBody);
});

test('adapter delegates subject-reference status only to the configured DII State Authority service',async()=>{
 const calls=[];
 const a=new DiiMasRegistrationHttpAdapter({
  serviceChannel:channel,
  registrationService:{async registerIdentity(){throw Error('must not run')}},
  subjectReferenceStatusService:{async resolveSubjectReference(input){calls.push(input);return{status:'active'}}},
 });
 const result=await a.resolveSubjectReference({trustedCaller:caller,request:{tenantId:'tenant-a',subjectRef:'subject-a'}});
 assert.deepEqual(result,{status:'active'});
 assert.deepEqual(calls,[{trustedCaller:caller,request:{tenantId:'tenant-a',subjectRef:'subject-a'}}]);
});
