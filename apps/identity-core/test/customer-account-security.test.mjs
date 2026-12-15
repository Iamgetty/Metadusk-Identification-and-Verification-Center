import test from 'node:test';
import assert from 'node:assert/strict';
import { createCustomerAccountSecurityServices } from '../src/customer-account-security.mjs';
const identity='mdi_ext_dGVuYW50LWE.Y3VzdG9tZXItdXNlci0x';
test('account security capabilities delegate to customer provider and sanitize session metadata',async()=>{
 const calls=[];
 const provider={
  async requestPasswordReset(input,ctx){calls.push(['reset',input.email,ctx.tenantId]);},
  async completePasswordReset(input){calls.push(['complete',input.token]);return true;},
  async requestEmailVerification(subject){calls.push(['email',subject]);},
  async completeEmailVerification(input){calls.push(['verify',input.token]);return true;},
  async listSessions(subject){calls.push(['sessions',subject]);return[{id:'session-1',createdAt:'2026-01-01T00:00:00Z',current:true,ipAddress:'private'}]},
  async revokeSession(subject,id){calls.push(['revoke',subject,id]);return true;},
  async revokeAllSessions(subject){calls.push(['revoke-all',subject]);return 2;},
  async beginMfaEnrollment(subject,method){calls.push(['mfa',subject,method]);return{challengeId:'challenge-1',provisioningUri:'otpauth://totp/private'}},
  async confirmMfaEnrollment(){return true;},async disableMfa(){return true;}
 };
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 assert.deepEqual(await s.requestPasswordReset('person@example.com'),{accepted:true});
 assert.deepEqual(await s.completePasswordReset('a'.repeat(32),'a sufficiently long password'),{completed:true});
 assert.deepEqual(await s.requestEmailVerification(identity),{accepted:true});
 assert.deepEqual(await s.completeEmailVerification('b'.repeat(32)),{verified:true});
 const sessions=await s.listSessions(identity);assert.equal(sessions[0].id,'session-1');assert.equal('ipAddress'in sessions[0],false);
 assert.deepEqual(await s.revokeSession(identity,'session-1'),{revoked:true});
 assert.deepEqual(await s.revokeAllSessions(identity),{revoked:2});
 assert.equal((await s.beginMfaEnrollment(identity,'totp')).challengeId,'challenge-1');
 assert.deepEqual(await s.confirmMfaEnrollment(identity,'challenge-1','123456'),{enabled:true});
 assert.deepEqual(await s.disableMfa(identity,'totp','123456'),{disabled:true});
 assert.equal(calls.length,8);
});
test('account security validates input and does not silently create local fallback capabilities',async()=>{
 const s=createCustomerAccountSecurityServices({provider:{},tenantId:'tenant-a'});
 await assert.rejects(s.requestPasswordReset('bad'),{code:'INVALID_EMAIL'});
 await assert.rejects(s.completePasswordReset('bad','short'),{code:'INVALID_RECOVERY_REQUEST'});
 await assert.rejects(s.beginMfaEnrollment(identity,'sms'),{code:'INVALID_MFA_METHOD'});
 await assert.rejects(s.requestPasswordReset('person@example.com'),{code:'CAPABILITY_NOT_CONFIGURED'});
 await assert.rejects(s.confirmMfaEnrollment(identity,'challenge-1','ABC123'),{code:'INVALID_MFA_RESPONSE'});
 await assert.rejects(s.disableMfa(identity,'totp','123-56'),{code:'INVALID_MFA_RESPONSE'});
});
test('provider failures are sanitized',async()=>{
 const s=createCustomerAccountSecurityServices({provider:{async requestPasswordReset(){throw new Error('private host and password')}},tenantId:'tenant-a'});
 await assert.rejects(s.requestPasswordReset('person@example.com'),e=>e.code==='CUSTOMER_IDENTITY_PROVIDER_UNAVAILABLE'&&!e.message.includes('private host'));
});

test('WebAuthn enrollment and step-up accept bounded credential response objects',async()=>{
 const received=[];
 const credential={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',attestationObject:'BAUG'}};
 const assertion={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ',userHandle:null}};
 const provider={async confirmMfaEnrollment(subject,challenge,response,ctx){received.push({subject,challenge,response,tenant:ctx.tenantId});return true;},async beginMfaDisable(){return{challengeId:'disable-1',publicOptions:{challenge:'AQID'}}},async disableMfa(subject,method,response){received.push({subject,method,response});return true;}};
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 assert.deepEqual(await s.confirmMfaEnrollment(identity,'challenge-1',credential),{enabled:true});
 await s.beginMfaDisable(identity,'webauthn');
  assert.deepEqual(await s.disableMfa(identity,'webauthn',assertion,'disable-1'),{disabled:true});
 assert.equal(received[0].response.response.attestationObject,'BAUG');
 assert.equal(received[1].response.response.response.signature,'BwgJ');
 await assert.rejects(s.confirmMfaEnrollment(identity,'challenge-1',{id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID'}}),{code:'INVALID_MFA_RESPONSE'});
 await assert.rejects(s.disableMfa(identity,'webauthn','123456'),{code:'INVALID_MFA_RESPONSE'});
});

test('WebAuthn enrollment requires attestation and disable requires an assertion',async()=>{
 const s=createCustomerAccountSecurityServices({provider:{async confirmMfaEnrollment(){return true},async disableMfa(){return true}},tenantId:'tenant-a'});
 const registration={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',attestationObject:'BAUG'}};
 const assertion={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ'}};
 await assert.rejects(s.confirmMfaEnrollment(identity,'challenge-1',assertion),{code:'INVALID_MFA_RESPONSE'});
 await assert.rejects(s.disableMfa(identity,'webauthn',registration),{code:'INVALID_MFA_RESPONSE'});
});

test('WebAuthn disable requires a customer-issued challenge',async()=>{
 const assertion={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ'}};
 const provider={async beginMfaDisable(){return{challengeId:'disable-1',publicOptions:{challenge:'AQID'}}},async disableMfa(subject,method,proof){return proof.challengeId==='disable-1'&&proof.response.response.signature==='BwgJ'}};
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 assert.deepEqual(await s.beginMfaDisable(identity,'webauthn'),{challengeId:'disable-1',method:'webauthn',publicOptions:{challenge:'AQID'}});
 assert.deepEqual(await s.disableMfa(identity,'webauthn',assertion,'disable-1'),{disabled:true});
 await assert.rejects(s.disableMfa(identity,'webauthn',assertion),{code:'INVALID_MFA_RESPONSE'});
});

test('session metadata rejects malformed timestamps instead of silently returning them',async()=>{
 const s=createCustomerAccountSecurityServices({provider:{async listSessions(){return[{id:'session-1',createdAt:'yesterday',lastSeenAt:null,expiresAt:null}]}},tenantId:'tenant-a'});
 await assert.rejects(s.listSessions(identity),{code:'INVALID_SESSION_METADATA'});
});

test('MFA enrollment metadata is method-specific and bounded',async()=>{
 const webauthn=createCustomerAccountSecurityServices({provider:{async beginMfaEnrollment(){return{challengeId:'challenge-1',publicOptions:{challenge:'AQID',rp:{id:'identity.example',name:'Metadusk'}}}}},tenantId:'tenant-a'});
 assert.deepEqual(await webauthn.beginMfaEnrollment(identity,'webauthn'),{challengeId:'challenge-1',method:'webauthn',publicOptions:{challenge:'AQID',rp:{id:'identity.example',name:'Metadusk'}}});
 const oversized=createCustomerAccountSecurityServices({provider:{async beginMfaEnrollment(){return{challengeId:'challenge-1',publicOptions:{challenge:'x'.repeat(9000)}}}},tenantId:'tenant-a'});
 await assert.rejects(oversized.beginMfaEnrollment(identity,'webauthn'),{code:'INVALID_MFA_RESPONSE'});
 const invalidTotp=createCustomerAccountSecurityServices({provider:{async beginMfaEnrollment(){return{challengeId:'challenge-1',provisioningUri:'https://example.com/secret'}}},tenantId:'tenant-a'});
 await assert.rejects(invalidTotp.beginMfaEnrollment(identity,'totp'),{code:'INVALID_MFA_RESPONSE'});
});


test('TOTP enrollment rejects HOTP provisioning URIs',async()=>{
 const provider={async beginMfaEnrollment(){return{challengeId:'challenge-1',provisioningUri:'otpauth://hotp/account'}}};
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 await assert.rejects(s.beginMfaEnrollment(identity,'totp'),{code:'INVALID_MFA_RESPONSE'});
});

test('session metadata rejects impossible calendar dates', async () => {
 const s=createCustomerAccountSecurityServices({provider:{async listSessions(){return[{id:'session-1',createdAt:'2026-02-30T00:00:00Z',lastSeenAt:null,expiresAt:null}]}},tenantId:'tenant-a'});
 await assert.rejects(s.listSessions(identity),{code:'INVALID_SESSION_METADATA'});
});


test('customer account-security delegates WebAuthn login proof and validates the returned session', async () => {
 const assertion={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ'}};
 let received;
 const provider={async completeMfaLogin(input,context){
  received={input,tenantId:context.tenantId};
  return {subject:'customer-user-1',sessionToken:'s'.repeat(43),
   expiresAt:new Date(Date.now()+60_000).toISOString(),authTime:new Date(Date.now()-1_000).toISOString()};
 },async getIdentity(subject){return{subject,status:'active'}},async revokeSession(){return true}};
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 const result=await s.completeMfaLogin('c'.repeat(43),assertion,'webauthn',{ipAddress:'192.0.2.10',userAgent:'synthetic-test'});
 assert.equal(received.tenantId,'tenant-a');
 assert.equal(received.input.method,'webauthn');
 assert.equal(received.input.proof.response.signature,'BwgJ');
 assert.equal(result.identity.id,identity);
 assert.equal(result.token,'s'.repeat(43));
 assert.equal(Date.parse(result.expiresAt)>Date.now(),true);
 await assert.rejects(s.completeMfaLogin('c'.repeat(43),'123456','webauthn'),{code:'INVALID_MFA_RESPONSE'});
});

test('customer account-security rejects malformed or expired MFA provider sessions', async () => {
 const proof={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ'}};
 const invalid=createCustomerAccountSecurityServices({tenantId:'tenant-a',provider:{async completeMfaLogin(){return{
  subject:'customer-user-1',sessionToken:'short',expiresAt:new Date(Date.now()-1000).toISOString(),
  authTime:new Date(Date.now()-2000).toISOString(),
 }}}});
 await assert.rejects(invalid.completeMfaLogin('c'.repeat(43),proof,'webauthn'),{code:'INVALID_CUSTOMER_SESSION'});
});


test('customer MFA login revokes the issued session when the identity is no longer active', async () => {
 let revoked = false;
 const provider = {
  async completeMfaLogin() { return {subject:'customer-user-1',sessionToken:'s'.repeat(43),
   expiresAt:new Date(Date.now()+60_000).toISOString(),authTime:new Date(Date.now()-1_000).toISOString()}; },
  async getIdentity(subject) { return {subject,status:'suspended'}; },
  async revokeSession(token,context) { revoked = token === 's'.repeat(43) && context.tenantId === 'tenant-a'; return true; },
 };
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 const assertion={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'BAUG',signature:'BwgJ'}};
 assert.equal(await s.completeMfaLogin('c'.repeat(43),assertion,'webauthn'),null);
 assert.equal(revoked,true);
});


test('customer MFA enrollment returns bounded one-time recovery codes only after provider confirmation', async () => {
 const recoveryCodes=Array.from({length:10},(_,i)=>('000000000000000'+i).slice(-16).toUpperCase().replace(/(.{4})(.{4})(.{4})(.{4})/,'$1-$2-$3-$4'));
 const s=createCustomerAccountSecurityServices({tenantId:'tenant-a',provider:{
  async confirmMfaEnrollment(){return{enabled:true,recoveryCodes};}
 }});
 const result=await s.confirmMfaEnrollment(identity,'enrollment-1','123456');
 assert.deepEqual(result,{enabled:true,recoveryCodes});
});

test('customer recovery-code MFA login delegates atomic one-time consumption', async () => {
 let consumed=false;
 const provider={
  async completeMfaLogin(input){
   if(input.method!=='recovery_code'||input.proof!=='A1B2-C3D4-E5F6-7788'||consumed)return null;
   consumed=true;
   return{subject:'customer-user-1',sessionToken:'r'.repeat(43),
    expiresAt:new Date(Date.now()+60_000).toISOString(),authTime:new Date(Date.now()-1_000).toISOString()};
  },
  async getIdentity(subject){return{subject,status:'active'};},
 };
 const s=createCustomerAccountSecurityServices({provider,tenantId:'tenant-a'});
 const first=await s.completeMfaLogin('a'.repeat(43),'A1B2-C3D4-E5F6-7788','recovery_code');
 const replay=await s.completeMfaLogin('b'.repeat(43),'A1B2-C3D4-E5F6-7788','recovery_code');
 assert.equal(first.token,'r'.repeat(43));
 assert.equal(replay,null);
 await assert.rejects(s.completeMfaLogin('c'.repeat(43),'not-a-recovery-code','recovery_code'),{code:'INVALID_MFA_RESPONSE'});
});

test('customer provider recovery-code lists must be unique and well-formed', async () => {
 const invalid=createCustomerAccountSecurityServices({tenantId:'tenant-a',provider:{
  async confirmMfaEnrollment(){return{enabled:true,recoveryCodes:['A1B2-C3D4-E5F6-7788','A1B2-C3D4-E5F6-7788']};}
 }});
 await assert.rejects(invalid.confirmMfaEnrollment(identity,'enrollment-1','123456'),{code:'INVALID_MFA_RESPONSE'});
});


test('customer current-MFA verification is tenant-bound and reports required versus verified state', async () => {
 let received;
 const s=createCustomerAccountSecurityServices({tenantId:'tenant-a',provider:{
  async verifyCurrentMfa(subject,input,context){received={subject,input,tenantId:context.tenantId};return{required:true,verified:true};}
 }});
 const result=await s.verifyCurrentMfa(identity,'123456','totp');
 assert.deepEqual(result,{required:true,verified:true});
 assert.equal(received.subject,'customer-user-1');
 assert.equal(received.tenantId,'tenant-a');
 assert.equal(received.input.method,'totp');
 assert.equal(received.input.proof,'123456');
});

test('customer current-MFA verification fails closed on malformed provider responses', async () => {
 const s=createCustomerAccountSecurityServices({tenantId:'tenant-a',provider:{
  async verifyCurrentMfa(){return{required:false,verified:false};}
 }});
 await assert.rejects(s.verifyCurrentMfa(identity,'123456','totp'),{code:'INVALID_MFA_RESPONSE'});
});


test('account-security identity decoder rejects encoded control characters before provider calls', async () => {
 let called=false;
 const s=createCustomerAccountSecurityServices({provider:{async requestEmailVerification(){called=true}},tenantId:'tenant-a'});
 const tenant=Buffer.from('tenant-a').toString('base64url');
 const subject=Buffer.from('customer\u0000user').toString('base64url');
 await assert.rejects(s.requestEmailVerification(`mdi_ext_${tenant}.${subject}`),{code:'INVALID_CUSTOMER_IDENTITY'});
 assert.equal(called,false);
});

test('MFA recovery-code capability requires an explicit provider declaration', () => {
 const undeclared=createCustomerAccountSecurityServices({
  tenantId:'tenant-a',provider:{async completeMfaLogin(){return null;}}
 });
 const declared=createCustomerAccountSecurityServices({
  tenantId:'tenant-a',provider:{capabilities:{recoveryCodes:true},async completeMfaLogin(){return null;}}
 });
 assert.equal(undeclared.capabilities.recoveryCodes,false);
 assert.equal(declared.capabilities.recoveryCodes,true);
});
