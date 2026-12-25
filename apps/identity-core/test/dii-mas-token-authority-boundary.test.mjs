import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

test('first-party token boundary disables DII-owned OAuth and OIDC routes before invoking legacy services',async()=>{
 let calls=0;
 const server=createIdentityHttpServer({
  identityService:{async register(){calls++;}},authenticationService:{async authenticate(){calls++;}},
  applicationRegistry:{async find(){calls++;},async authenticate(){calls++;}},
  serviceIdentityRegistry:{async find(){calls++;},async authenticate(){calls++;}},
  oauthServer:{async issueClientCredentials(){calls++;},async introspectAsync(){calls++;},async revokeAsync(){calls++;},metadata(){calls++;return{};},keys:{jwks(){calls++;return{keys:[{kid:'legacy-public-key',kty:'OKP',crv:'Ed25519',x:'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}]}}}},
  oidcServer:{async exchangeCode(){calls++;},async exchangeRefreshToken(){calls++;},async beginAuthorization(){calls++;},async completeConsent(){calls++;},async userInfo(){calls++;},metadata(){calls++;return{};},keys:{jwks(){calls++;return{keys:[]}}}},
  federationService:{async exchange(){calls++;},async revokeAsync(){calls++;},metadata(){calls++;return{};},keys:{jwks(){calls++;return{keys:[]}}}},
  disableLegacyTokenFlows:true,logger(){},
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
 try{
  const origin='http://127.0.0.1:'+server.address().port;
  const requests=[
   ['GET','/.well-known/oauth-authorization-server'],
   ['GET','/.well-known/openid-configuration'],
   ['GET','/oauth2/authorize?response_type=code'],
   ['POST','/oauth2/authorize'],
   ['POST','/oauth2/token'],
   ['POST','/oauth2/revoke'],
   ['POST','/oauth2/introspect'],
   ['POST','/oauth2/consent'],
   ['GET','/oauth2/consents'],
   ['POST','/oauth2/consent/revoke'],
   ['GET','/oauth2/userinfo'],
   ['POST','/oauth2/userinfo'],
   ['POST','/oauth2/federation/revoke'],
  ];
  for(const [method,path] of requests){
   const response=await fetch(origin+path,{method,headers:{'content-type':'application/x-www-form-urlencoded'},body:method==='POST'?'grant_type=client_credentials':undefined});
   assert.equal(response.status,410,path);
   assert.equal((await response.json()).error.code,'token_authority_moved',path);
  }
  assert.equal(calls,0);
  const jwksResponse=await fetch(origin+'/oauth2/jwks');
  assert.equal(jwksResponse.status,200);
  const jwks=await jwksResponse.json();
  assert.equal(jwks.keys[0].kid,'legacy-public-key');
  assert.equal(calls,3);
 }finally{await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()))}
});

 
test('first-party password authority blocks legacy MFA, email verification, deletion recovery and federated OIDC login',async()=>{
 let calls=0;
 const server=createIdentityHttpServer({
  identityService:{async register(){calls++;}},authenticationService:{async login(){calls++;},async completeMfaLogin(){calls++;},async cancelPendingDeletion(){calls++;}},
  accountSecurityService:{async completeEmailVerification(){calls++;}},
  accountDeletionService:{},oidcLoginProvider:{async beginLogin(){calls++;},async completeLogin(){calls++;}},
  disableLegacyPasswordFlows:true,logger(){},
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
 try{
  const origin='http://127.0.0.1:'+server.address().port;
  const requests=[
   ['POST','/v1/sessions/mfa'],
   ['POST','/v1/sessions/mfa/verify'],
   ['POST','/v1/sessions/revoke-all'],
   ['POST','/v1/account/password'],
   ['POST','/v1/account-recovery/requests'],
   ['POST','/v1/account-recovery/complete'],
   ['POST','/v1/account-deletion/cancel'],
   ['POST','/v1/account-deletion/requests'],
   ['POST','/v1/email-verification/requests'],
   ['POST','/v1/email-verification/complete'],
   ['POST','/v1/mfa/enrollments'],
   ['POST','/v1/mfa/enrollments/confirm'],
   ['POST','/v1/mfa/disable/challenges'],
   ['POST','/v1/mfa/disable'],
   ['GET','/v1/sessions'],
   ['DELETE','/v1/sessions/session-123'],
   ['DELETE','/v1/sessions/current'],
   ['GET','/v1/organisations/org-123/security/members/identity-123/sessions'],
   ['DELETE','/v1/organisations/org-123/security/members/identity-123/sessions/session-123'],
   ['POST','/v1/oidc/authorize'],
   ['GET','/v1/oidc/callback?code=legacy&state=legacy'],
  ];
  for(const [method,path] of requests){
   const response=await fetch(origin+path,{method,headers:{'content-type':'application/json'},body:method==='POST'?'{}':undefined});
   assert.equal(response.status,410,path);
   assert.equal((await response.json()).error.code,'credential_authority_moved',path);
  }
  assert.equal(calls,0);
 }finally{await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()))}
});
