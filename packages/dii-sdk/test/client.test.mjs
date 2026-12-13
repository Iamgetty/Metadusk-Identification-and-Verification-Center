import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiClient, DiiSdkError } from '../dist/index.js';
const token='a'.repeat(40);
test('DII client sends bearer token to identity API without caching it',async()=>{
 let calls=0,seen;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>{calls++;return token;},fetcher:async(input,init)=>{seen={url:String(input),init};return new Response(JSON.stringify({identity:{id:'mdi_test',email:null,displayName:null,status:'active'}}),{status:200});}});
 const result=await client.getCurrentIdentity();
 assert.equal(result.identity.id,'mdi_test');assert.equal(calls,1);
 assert.equal(seen.url,'https://identity.example/v1/identities/me');
 assert.equal(new Headers(seen.init.headers).get('authorization'),`Bearer ${token}`);
 assert.equal(seen.init.cache,'no-store');
});
test('DII client rejects non-HTTPS public origins and URL path injection',()=>{
 assert.throws(()=>new DiiClient({baseUrl:'http://identity.example',getAccessToken:()=>token}),/HTTPS/);
 assert.throws(()=>new DiiClient({baseUrl:'https://identity.example/attacker',getAccessToken:()=>token}),/HTTPS/);
});
test('DII client surfaces structured API errors without leaking transport details',async()=>{
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async()=>new Response(JSON.stringify({error:{code:'forbidden',message:'Not allowed'}}),{status:403})});
 await assert.rejects(client.getCurrentIdentity(),e=>e instanceof DiiSdkError&&e.status===403&&e.code==='forbidden');
});
test('DII token-provider timeout fails closed without calling the API',async()=>{
 let calls=0;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>new Promise(()=>{}),timeoutMs:1000,fetcher:async()=>{calls++;return new Response('{}');}});
 await assert.rejects(client.getCurrentIdentity(),e=>e instanceof DiiSdkError&&e.code==='token_provider_error');
 assert.equal(calls,0);
});

test('DII SDK exposes profile update and authorization catalogue',async()=>{
 const seen=[];
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  seen.push({url:String(input),method:init.method});
  return new Response(JSON.stringify(String(input).endsWith('/v1/identities/me')?{identity:{id:'mdi_test',email:null,displayName:'Updated',status:'active'}}:{permissions:['organisation:read'],roles:{owner:['organisation:read']},policyVersion:'1'}),{status:200});
 }});
 const updated=await client.updateCurrentIdentity({displayName:'Updated'});
 const catalogue=await client.getAuthorizationCatalogue();
 assert.equal(updated.identity.displayName,'Updated');
 assert.deepEqual(catalogue.permissions,['organisation:read']);
 assert.deepEqual(seen.map(x=>x.method),['PATCH','GET']);
});
test('DII SDK validates federation resource configuration before network access',async()=>{
 let calls=0;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async()=>{calls++;return new Response('{}');}});
 await assert.rejects(client.createFederationResource({name:'Resource',audience:'http://resource.example',clientIds:['mdi_app_'+'a'.repeat(32)],scopes:['resource:read']}),/HTTPS/);
 await assert.rejects(client.createFederationResource({name:'Resource',audience:'https://resource.example/',clientIds:[],scopes:['resource:read']}),/client IDs/);
 assert.equal(calls,0);
});
test('DII SDK creates and lists federation resources',async()=>{
 const resource={id:'mdi_res_'+'b'.repeat(32),ownerIdentityId:'mdi_test',name:'Resource',audience:'https://resource.example/',clientIds:['mdi_app_'+'a'.repeat(32)],scopes:['resource:read'],status:'active',createdAt:'2026-01-01T00:00:00.000Z',updatedAt:'2026-01-01T00:00:00.000Z'};
 let calls=0;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  calls++;
  return new Response(JSON.stringify(init.method==='POST'?resource:{resources:[resource]}),{status:200});
 }});
 const created=await client.createFederationResource({name:'Resource',audience:'https://resource.example/',clientIds:resource.clientIds,scopes:resource.scopes});
 const listed=await client.listFederationResources();
 assert.equal(created.id,resource.id);assert.equal(listed[0].audience,resource.audience);assert.equal(calls,2);
});

test('DII SDK revokes federation resources',async()=>{
 let seen;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  seen={url:String(input),method:init.method};
  return new Response(JSON.stringify({revoked:true}),{status:200});
 }});
 const revoked=await client.revokeFederationResource('mdi_res_'+'b'.repeat(32));
 assert.equal(revoked,true);
 assert.equal(seen.method,'DELETE');
 assert.equal(seen.url,'https://identity.example/v1/federation/resources/mdi_res_'+'b'.repeat(32));
});

test('DII SDK manages sessions and accepts the logout 204 response',async()=>{
 const seen=[];
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  seen.push({path:new URL(String(input)).pathname,method:init.method});
  if(init.method==='DELETE')return new Response(null,{status:204});
  return new Response(JSON.stringify(init.method==='GET'?{sessions:[{id:'session-1',current:true}]}:{revoked:2}),{status:200});
 }});
 assert.equal((await client.listSessions())[0].id,'session-1');
 assert.deepEqual(await client.revokeAllSessions(),{revoked:2});
 await client.logout();
 assert.deepEqual(seen.map(x=>x.method),['GET','POST','DELETE']);
});
test('DII SDK exposes password and MFA lifecycle endpoints',async()=>{
 const seen=[];
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  seen.push({path:new URL(String(input)).pathname,body:init.body});
  return new Response(JSON.stringify({challengeId:'challenge-1',status:'pending'}),{status:200});
 }});
 await client.changePassword({currentPassword:'current-secret',newPassword:'new-secret'});
 await client.beginMfaEnrollment('totp');
 await client.confirmMfaEnrollment({challengeId:'challenge-1',response:'123456'});
 await client.beginMfaDisable('totp');
 await client.disableMfa({method:'totp',response:'123456',challengeId:'challenge-1'});
 assert.deepEqual(seen.map(x=>x.path),['/v1/account/password','/v1/mfa/enrollments','/v1/mfa/enrollments/confirm','/v1/mfa/disable/challenges','/v1/mfa/disable']);
});

test('DII SDK manages applications, organisation members and service identities',async()=>{
 const calls=[];
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async(input,init)=>{
  const url=new URL(String(input)),path=url.pathname; calls.push({path,method:init.method,body:init.body});
  if(path.endsWith('/scopes'))return new Response(JSON.stringify({application:{id:'mdi_app_'+'a'.repeat(32),scopes:['openid']},serviceIdentity:{id:'svc-1',scopes:['organisation:read']}}),{status:200});
  if(path.startsWith('/v1/applications/')&&path.endsWith('/secret/rotate'))return new Response(JSON.stringify({application:{id:'app-1'},clientSecret:'rotated-secret'}),{status:200});
  if(path.endsWith('/members')&&init.method==='GET')return new Response(JSON.stringify({members:[{identityId:'mdi_identity_1',role:'member'}]}),{status:200});
  if(path.endsWith('/members')&&init.method==='POST')return new Response(JSON.stringify({membership:{identityId:'mdi_identity_2',role:'admin'}}),{status:201});
  if(path.includes('/members/')&&init.method==='PATCH')return new Response(JSON.stringify({membership:{identityId:'mdi_identity_2',role:'owner'}}),{status:200});
  if(path.endsWith('/service-identities')&&init.method==='GET')return new Response(JSON.stringify({serviceIdentities:[{id:'svc-1'}]}),{status:200});
  if(path.endsWith('/service-identities')&&init.method==='POST')return new Response(JSON.stringify({serviceIdentity:{id:'mdi_svc_'+'c'.repeat(32)},clientSecret:'one-time-secret'}),{status:201});
  if(path.includes('/service-identities/')&&path.endsWith('/secret/rotate'))return new Response(JSON.stringify({serviceIdentity:{id:'mdi_svc_'+'c'.repeat(32)},clientSecret:'rotated'}),{status:200});
  if(init.method==='DELETE')return new Response(null,{status:204});
  return new Response(JSON.stringify({revoked:true}),{status:200});
 }});
 const appId='mdi_app_'+'a'.repeat(32),orgId='mdi_org_'+'b'.repeat(32);
 await client.updateApplicationScopes(appId,['openid']);
 const rotated=await client.rotateApplicationSecret(appId);
 assert.equal(rotated.clientSecret,'rotated-secret');
 await client.revokeApplication(appId);
 assert.equal((await client.listOrganisationMembers(orgId)).length,1);
 await client.addOrganisationMember({organisationId:orgId,identityId:'mdi_identity_2',role:'admin'});
 await client.updateOrganisationMemberRole({organisationId:orgId,identityId:'mdi_identity_2',role:'owner'});
 await client.removeOrganisationMember(orgId,'mdi_identity_2');
 assert.equal((await client.listServiceIdentities(orgId)).length,1);
 const createdService=await client.createServiceIdentity({organisationId:orgId,name:'Build agent',scopes:['organisation:read']});\n assert.equal(createdService.clientSecret,'one-time-secret');
 await client.updateServiceIdentityScopes({organisationId:orgId,serviceIdentityId:'svc-1',scopes:['organisation:read']});
 const rotatedService=await client.rotateServiceIdentitySecret(orgId,'svc-1');\n assert.equal(rotatedService.clientSecret,'rotated');
 await client.revokeServiceIdentity(orgId,'svc-1');
 assert.equal(calls.length,12);
 assert.equal(calls[0].path,`/v1/applications/${appId}/scopes`);
 assert.equal(calls[4].method,'GET');
});
test('DII SDK rejects malformed organisation and application identifiers before network access',async()=>{
 let calls=0;
 const client=new DiiClient({baseUrl:'https://identity.example',getAccessToken:()=>token,fetcher:async()=>{calls++;return new Response('{}');}});
 await assert.rejects(client.listOrganisationMembers('bad'),/organisation ID/);
 await assert.rejects(client.revokeApplication('bad'),/application ID/);
 await assert.rejects(client.removeOrganisationMember('mdi_org_'+'b'.repeat(32),'bad/name'),/identity IDs/);
 await assert.rejects(client.createServiceIdentity({organisationId:'mdi_org_'+'b'.repeat(32),name:'Agent',scopes:[]}),/unique scopes/);
 assert.equal(calls,0);
});
