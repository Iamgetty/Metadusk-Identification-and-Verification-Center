import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import { createDiiMasSubjectTrustProvider } from '../src/mas-postgres-evidence-trust-provider.mjs';
import { PostgresMasSubjectReferenceRegistry } from '../src/postgres-mas-subject-reference-registry.mjs';

const tenantId = 'tenant-a';
const authorityId = 'mas-authority-a';
const organisationId = 'organisation-a';
const actorIdentityId = 'mas-owner-a';
const tenantEvidenceRef = 'tenant-evidence-a';
const subjectRef = 'mas-subject-a';
const subjectEvidenceRef = 'subject-evidence-a';
const identityId = 'dii-identity-a';
const issuedAt = '2026-12-22T08:30:00.000Z';
const now = new Date(issuedAt);

function signedPayload(payload, privateKey) {
  const canonical = JSON.stringify(Object.fromEntries(Object.entries(payload).sort(([a],[b]) => a.localeCompare(b))));
  return signEd25519(null, Buffer.from(canonical,'utf8'), privateKey).toString('base64url');
}

function fixture({ writable = false, revokedKey = false, revokedTenant = false } = {}) {
  const tenantPair = generateKeyPairSync('ed25519');
  const subjectPair = generateKeyPairSync('ed25519');
  const tenantPayload = {
    contractVersion:'1',type:'mas.tenant-organisation-binding',tenantId,authorityId,
    organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,issuedAt,
  };
  const subjectPayload = {
    contractVersion:'1',type:'mas.subject-link',tenantId,authorityId,subjectRef,
    identityId,actorIdentityId,evidenceRef:subjectEvidenceRef,organisationId,issuedAt,
  };
  const rows = {
    tenant: revokedTenant ? null : {
      key_id:'mas-tenant-key',payload:tenantPayload,
      signature:signedPayload(tenantPayload,tenantPair.privateKey),status:'active',revoked_at:null,
    },
    subject: {
      key_id:'mas-subject-key',payload:subjectPayload,
      signature:signedPayload(subjectPayload,subjectPair.privateKey),status:'active',revoked_at:null,
    },
  };
  class FakePool {
    constructor(options) { this.options=options; this.ended=false; this.readOnlyDepth=0; }
    async query(sql, values=[]) {
      if ((sql.includes('FROM mas_auth.dii_subject_link_evidence') ||
           sql.includes('FROM mas_auth.dii_evidence_signing_keys')) && this.readOnlyDepth < 1) {
        throw new Error('MAS evidence and signing-key reads require an explicit read-only transaction.');
      }
      if (sql.includes("current_setting('transaction_read_only')")) return { rows:[{transaction_read_only:'on'}] };
      if (sql.includes('to_regclass')) return { rows:[{
        tenant_ready:true,subject_ready:true,keys_ready:true,private_bindings_ready:true,private_events_ready:true,default_read_only:'on',
        schema_usage:true,schema_create:false,database_create:false,no_schema_create:true,
      }] };
      if (sql.includes('FROM pg_roles')) return { rows:[{
        rolsuper:false,rolbypassrls:false,rolcreaterole:false,rolcreatedb:false,rolreplication:false,
      }] };
      if (sql.includes('has_table_privilege')) {
        return { rows:[Object.fromEntries([
          'tenant_select','subject_select','keys_select',
        ].map(k=>[k,true]).concat([
          'tenant_insert','tenant_update','tenant_delete','tenant_truncate',
          'subject_insert','subject_update','subject_delete','subject_truncate',
          'keys_insert','keys_update','keys_delete','keys_truncate',
          'tenant_trigger','subject_trigger','keys_trigger',
          'tenant_references','subject_references','keys_references',
          'private_bindings_select','private_bindings_insert','private_bindings_update','private_bindings_delete',
          'private_bindings_truncate','private_bindings_trigger','private_bindings_references',
          'private_events_select','private_events_insert','private_events_update','private_events_delete',
          'private_events_truncate','private_events_trigger','private_events_references',
        ].map(k=>[k,writable])))] };
      }
      if (sql.includes('FROM mas_auth.dii_tenant_organisation_bindings')) {
        return { rowCount:rows.tenant?1:0,rows:rows.tenant?[rows.tenant]:[] };
      }
      if (sql.includes('FROM mas_auth.dii_subject_link_evidence')) {
        return { rowCount:1,rows:[rows.subject] };
      }
      if (sql.includes('FROM mas_auth.dii_evidence_signing_keys')) {
        const purpose=values[4];
        return { rowCount:1,rows:[{
          key_id:values[0],status:revokedKey?'revoked':'active',algorithm:'Ed25519',
          service_identity:'mas',tenant_id:tenantId,authority_id:authorityId,purpose,
          public_key_spki_pem:(purpose === 'mas-tenant-organisation-binding' ? tenantPair.publicKey : subjectPair.publicKey).export({type:'spki',format:'pem'}).toString(),
        }] };
      }
      throw new Error('Unexpected read-only MAS evidence query.');
    }
    async connect() {
      const pool=this;
      return {
        async query(sql,values=[]) {
          if (sql === 'BEGIN READ ONLY') { pool.readOnlyDepth += 1; return { rows:[] }; }
          if (sql === 'COMMIT' || sql === 'ROLLBACK') { pool.readOnlyDepth = Math.max(0,pool.readOnlyDepth-1); return { rows:[] }; }
          return pool.query(sql,values);
        },
        release() {},
      };
    }
    async end() { this.ended=true; }
  }
  const env={
    IDENTITY_MAS_EVIDENCE_DATABASE_URL:'postgresql://dii_reader:reader-password@mas-db.internal:5432/mas',
    IDENTITY_MAS_EVIDENCE_DATABASE_CA:'-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
    IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT:'-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----',
    IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY:'-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
  };
  return { FakePool, env, rows };
}

test('DII built-in verifier uses separate mTLS PostgreSQL pool, enforces read-only role and verifies signed MAS evidence',async()=>{
  const f=fixture();
  let pool;
  class CapturedPool extends f.FakePool { constructor(options){super(options);pool=this;} }
  const provider=await createDiiMasSubjectTrustProvider({env:f.env,PoolClass:CapturedPool,clock:()=>now});
  assert.equal(pool.options.ssl.rejectUnauthorized,true);
  assert.equal(pool.options.ssl.ca,f.env.IDENTITY_MAS_EVIDENCE_DATABASE_CA);
  assert.equal(pool.options.ssl.cert,f.env.IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT);
  assert.equal(pool.options.ssl.key,f.env.IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY);
  assert.match(pool.options.options,/default_transaction_read_only=on/);
  assert.equal(await provider.healthCheck(),true);
  assert.deepEqual(await provider.verifyTenantBindingEvidence({
    tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,operation:'resolve',
  }),{verified:true,tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef});
  assert.deepEqual(await provider.evidenceVerifier.verifyMasSubjectLink({
    tenantId,authorityId,organisationId,actorIdentityId,subjectRef,identityId,evidenceRef:subjectEvidenceRef,
  }),{verified:true,tenantId,authorityId,subjectRef,identityId,actorIdentityId,evidenceRef:subjectEvidenceRef,organisationId});
  assert.equal(Object.hasOwn(provider,'issueTenantBinding'),false);
  await provider.close();
  assert.equal(pool.ended,true);
});

test('DII verifier reports write-capable roles as unhealthy and rejects revoked evidence and keys',async()=>{
  const writable=fixture({writable:true});
  const writableProvider=await createDiiMasSubjectTrustProvider({env:writable.env,PoolClass:writable.FakePool,clock:()=>now});
  assert.equal(await writableProvider.healthCheck(),false);
  assert.equal((await writableProvider.verifyTenantBindingEvidence({
    tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,operation:'resolve',
  })).verified,true);
  await writableProvider.close();

  const subjectPool={
    async query(sql) {
      if(!sql.includes('FROM mas_subject_identity_links l')) throw new Error('Unexpected subject resolver query.');
      return {rows:[{
        mas_subject_ref:'must-not-leak',link_status:'active',identity_status:'active',
        service_status:null,service_organisation_id:null,organisation_id:organisationId,
        client_binding_status:'active',tenant_binding_status:'active',
        tenant_binding_actor_identity_id:actorIdentityId,tenant_binding_evidence_ref:tenantEvidenceRef,
        organisation_status:'active',organisation_owner_status:'active',
        client_status:'active',owner_status:'active',owner_membership_status:'active',
        principal_membership_status:'active',
      }]};
    },
    async connect(){throw new Error('No transaction expected in resolver query.');},
  };
  const subjectRegistry=new PostgresMasSubjectReferenceRegistry(subjectPool,{
    authorityId,
    verifyTenantBindingEvidence:writableProvider.verifyTenantBindingEvidence,
    verifyTenantBindingEvidenceHealthCheck:writableProvider.healthCheck,
  });
  const denied=await subjectRegistry.resolvePrincipalReference({
    tenantId,principalType:'person',principalRef:'dii-identity-a',clientId:'dii-client-a',
  });
  assert.equal(denied.status,'disabled');
  assert.equal(Object.hasOwn(denied,'subjectRef'),false);

  const revoked=fixture({revokedTenant:true,revokedKey:true});
  const revokedProvider=await createDiiMasSubjectTrustProvider({env:revoked.env,PoolClass:revoked.FakePool,clock:()=>now});
  assert.equal((await revokedProvider.verifyTenantBindingEvidence({
    tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,operation:'resolve',
  })).verified,false);
  assert.equal((await revokedProvider.evidenceVerifier.verifyMasSubjectLink({
    tenantId,authorityId,organisationId,actorIdentityId,subjectRef,identityId,evidenceRef:subjectEvidenceRef,
  })).verified,false);
  await revokedProvider.close();
});

test('DII verifier rejects insecure connection strings and incomplete mTLS configuration',async()=>{
  const f=fixture();
  await assert.rejects(createDiiMasSubjectTrustProvider({
    env:{...f.env,IDENTITY_MAS_EVIDENCE_DATABASE_URL:f.env.IDENTITY_MAS_EVIDENCE_DATABASE_URL+'?sslmode=disable'},
    PoolClass:f.FakePool,
  }),/TLS overrides/);
  await assert.rejects(createDiiMasSubjectTrustProvider({
    env:{...f.env,IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY:''},
    PoolClass:f.FakePool,
  }),/CLIENT_KEY/);
});
