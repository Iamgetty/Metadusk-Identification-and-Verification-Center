import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresMasTenantOrganisationRegistry } from '../src/postgres-mas-tenant-organisation-registry.mjs';

const request = { tenantId:'tenant-a',organisationId:'org-a',actorIdentityId:'admin-a',evidenceRef:'tenant-proof-a' };
function poolFor({ existing = null, actorRole = 'admin', organisationActive = true } = {}) {
  const calls = [];
  const pool = {
    calls,
    async query(sql, values = []) {
      calls.push({ scope:'pool',sql,values });
      if (sql.startsWith('SELECT 1 FROM mas_tenant_organisation_bindings')) return { rows:[] };
      if (sql.includes('FROM mas_tenant_organisation_bindings b')) return { rows: existing ? [{ ...existing, organisation_status:organisationActive?'active':'suspended',owner_status:'active' }] : [] };
      throw new Error('Unexpected pool query: '+sql);
    },
    async connect() {
      return {
        async query(sql,values=[]) {
          calls.push({scope:'client',sql,values});
          if (['BEGIN','COMMIT','ROLLBACK'].includes(sql)) return {rows:[]};
          if (sql.includes('FROM organisations o')) return {rows:organisationActive?[{id:'org-a'}]:[]};
          if (sql.includes('FROM organisation_memberships m')) return {rows:actorRole?[{role:actorRole}]:[]};
          if (sql.includes('INSERT INTO mas_tenant_organisation_bindings')) return {rows:[{
            id:values[0],tenant_id:values[1],mas_authority_id:values[2],organisation_id:values[3],
            bound_by_identity_id:values[4],evidence_ref:values[5],status:'active',
            created_at:new Date('2026-12-21T12:00:00.000Z'),updated_at:new Date('2026-12-21T12:00:00.000Z'),revoked_at:null,
          }]};
          if (sql.includes('INSERT INTO identity_audit_events')) return {rows:[]};
          throw new Error('Unexpected client query: '+sql);
        },
        release(){calls.push({scope:'client',sql:'RELEASE'});},
      };
    },
  };
  return pool;
}
const verifier = async input => ({ verified:true,...input });
verifier.healthCheck = async () => true;

test('tenant binding requires explicit configured authority and trusted evidence verifier', async()=>{
  const pool=poolFor();
  assert.throws(()=>new PostgresMasTenantOrganisationRegistry(pool),/authorityId is required/);
  const registry=new PostgresMasTenantOrganisationRegistry(pool,{authorityId:'mas-authority-a'});
  await assert.rejects(()=>registry.bind(request),{code:'DII_MAS_TENANT_BINDING_VERIFIER_REQUIRED'});
});

test('binds an exact tenant/authority to an active organisation only with verified evidence and owner/admin actor',async()=>{
  const pool=poolFor();
  const registry=new PostgresMasTenantOrganisationRegistry(pool,{authorityId:'mas-authority-a',verifyBindingEvidence:verifier});
  const result=await registry.bind(request);
  assert.equal(result.tenantId,'tenant-a');
  assert.equal(result.organisationId,'org-a');
  assert.equal(result.status,'active');
  assert.equal(pool.calls.some(c=>c.sql==='BEGIN'),true);
  assert.equal(pool.calls.some(c=>c.sql.includes('INSERT INTO identity_audit_events')),true);
  assert.equal(pool.calls.at(-2).sql,'COMMIT');
});

test('rejects mismatched evidence, inactive organisation and non-admin actor',async()=>{
  const mismatch=new PostgresMasTenantOrganisationRegistry(poolFor(),{
    authorityId:'mas-authority-a',
    verifyBindingEvidence:async input=>({...input,verified:true,tenantId:'tenant-b'}),
    verifyBindingEvidenceHealthCheck:async()=>true,
  });
  await assert.rejects(()=>mismatch.bind(request),{code:'DII_MAS_TENANT_BINDING_EVIDENCE_REJECTED'});
  const inactive=new PostgresMasTenantOrganisationRegistry(poolFor({organisationActive:false}),{authorityId:'mas-authority-a',verifyBindingEvidence:verifier});
  await assert.rejects(()=>inactive.bind(request),{code:'DII_ORGANISATION_NOT_ACTIVE'});
  const member=new PostgresMasTenantOrganisationRegistry(poolFor({actorRole:'member'}),{authorityId:'mas-authority-a',verifyBindingEvidence:verifier});
  await assert.rejects(()=>member.bind(request),{code:'DII_MAS_TENANT_BINDING_ACTOR_FORBIDDEN'});
});

test('tenant resolution is scoped to the configured authority and requires active organisation and owner',async()=>{
  const existing={id:'binding-a',tenant_id:'tenant-a',mas_authority_id:'mas-authority-a',organisation_id:'org-a',
    status:'active',bound_by_identity_id:'admin-a',evidence_ref:'tenant-proof-a',
    created_at:new Date('2026-12-21T12:00:00.000Z'),updated_at:new Date('2026-12-21T12:00:00.000Z'),revoked_at:null};
  const registry=new PostgresMasTenantOrganisationRegistry(poolFor({existing}),{authorityId:'mas-authority-a',verifyBindingEvidence:verifier,verifyBindingEvidenceHealthCheck:verifier.healthCheck});
  const result=await registry.resolve({tenantId:'tenant-a'});
  assert.equal(result.status,'active');
  const call=registry.pool.calls.find(c=>c.sql.includes('FROM mas_tenant_organisation_bindings b'));
  assert.deepEqual(call.values,['tenant-a','mas-authority-a']);
});

 
test('tenant binding resolution fails closed when its evidence verifier is absent or stale',async()=>{
  const existing={id:'binding-a',tenant_id:'tenant-a',mas_authority_id:'mas-authority-a',organisation_id:'org-a',
    status:'active',bound_by_identity_id:'admin-a',evidence_ref:'tenant-proof-a',
    created_at:new Date('2026-12-21T12:00:00.000Z'),updated_at:new Date('2026-12-21T12:00:00.000Z'),revoked_at:null};
  const withoutVerifier=new PostgresMasTenantOrganisationRegistry(poolFor({existing}),{authorityId:'mas-authority-a'});
  assert.equal((await withoutVerifier.resolve({tenantId:'tenant-a'})).status,'inactive');
  assert.equal(await withoutVerifier.healthCheck(),false);
  const stale=new PostgresMasTenantOrganisationRegistry(poolFor({existing}),{
    authorityId:'mas-authority-a',
    verifyBindingEvidence:async input=>({...input,verified:false}),
    verifyBindingEvidenceHealthCheck:async()=>true,
  });
  assert.equal((await stale.resolve({tenantId:'tenant-a'})).status,'inactive');
});


test('revokes an active tenant binding transactionally for an active owner/admin and audits the reason',async()=>{
  const calls=[];
  const now=new Date('2026-12-22T02:00:00.000Z');
  const pool={
    calls,
    async query(){return{rows:[]}},
    async connect(){return{
      async query(sql,values=[]){
        calls.push({sql,values});
        if(['BEGIN','COMMIT','ROLLBACK'].includes(sql))return{rows:[]};
        if(sql.includes('FROM mas_tenant_organisation_bindings b'))return{rows:[{id:'binding-a',organisation_id:'org-a',status:'active'}]};
        if(sql.includes('FROM organisations WHERE'))return{rows:[{id:'org-a'}]};
        if(sql.includes('FROM organisation_memberships m'))return{rows:[{role:'admin'}]};
        if(sql.includes('UPDATE mas_tenant_organisation_bindings'))return{rows:[{
          id:'binding-a',tenant_id:'tenant-a',mas_authority_id:'mas-authority-a',organisation_id:'org-a',
          status:'revoked',bound_by_identity_id:'owner-a',evidence_ref:'evidence-a',
          created_at:now,updated_at:now,revoked_at:now,
        }]};
        if(sql.includes('INSERT INTO identity_audit_events'))return{rows:[]};
        throw new Error('Unexpected query: '+sql);
      },
      release(){calls.push({sql:'RELEASE',values:[]})}
    }}
  };
  const registry=new PostgresMasTenantOrganisationRegistry(pool,{authorityId:'mas-authority-a'});
  const result=await registry.revoke({tenantId:'tenant-a',actorIdentityId:'admin-a',reasonCode:'security.review'});
  assert.equal(result.status,'revoked');
  assert.equal(result.tenantId,'tenant-a');
  assert.equal(calls.some(c=>c.sql.includes('FOR UPDATE')),true);
  assert.equal(calls.some(c=>c.sql.includes("status='revoked'")),true);
  assert.equal(calls.some(c=>c.sql.includes('mas.tenant_organisation.revoked')&&c.values[2].includes('security.review')),true);
  assert.equal(calls.at(-2).sql,'COMMIT');
});

test('tenant binding revocation rejects non-admin actors and malformed reason codes',async()=>{
  const pool={
    async query(){return{rows:[]}},
    async connect(){return{
      async query(sql){if(sql==='BEGIN'||sql==='ROLLBACK')return{rows:[]};if(sql.includes('FROM mas_tenant_organisation_bindings b'))return{rows:[{id:'binding-a',organisation_id:'org-a',status:'active'}]};if(sql.includes('FROM organisations WHERE'))return{rows:[{id:'org-a'}]};if(sql.includes('FROM organisation_memberships m'))return{rows:[{role:'member'}]};throw new Error('Unexpected query: '+sql)},
      release(){}
    }}
  };
  const registry=new PostgresMasTenantOrganisationRegistry(pool,{authorityId:'mas-authority-a'});
  await assert.rejects(()=>registry.revoke({tenantId:'tenant-a',actorIdentityId:'member-a',reasonCode:'security.review'}),{code:'DII_MAS_TENANT_BINDING_ACTOR_FORBIDDEN'});
  await assert.rejects(()=>registry.revoke({tenantId:'tenant-a',actorIdentityId:'admin-a',reasonCode:'Bad Reason!'}),/reasonCode/);
});
