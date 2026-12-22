import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import pg from 'pg';
import { createDiiMasSubjectTrustProvider } from '../src/mas-postgres-evidence-trust-provider.mjs';

const connectionString = process.env.IDENTITY_TEST_DATABASE_URL;

function canonicalJson(value) {
  return JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a.localeCompare(b))));
}
function quoteIdentifier(value) {
  return '"' + value.replaceAll('"','""') + '"';
}
function signed(payload,privateKey) {
  return signEd25519(null,Buffer.from(canonicalJson(payload),'utf8'),privateKey).toString('base64url');
}

test('DII verifies MAS evidence from a real PostgreSQL read-only role and observes evidence/key revocation',
  { skip: !connectionString && 'IDENTITY_TEST_DATABASE_URL is not configured' },
  async () => {
    const { Pool } = pg;
    const admin = new Pool({ connectionString, max: 2 });
    const tenantId='dii-mas-reader-'+randomUUID();
    const authorityId='mas-reader-authority';
    const organisationId='mas-reader-organisation';
    const actorIdentityId='mas-reader-owner';
    const tenantEvidenceRef='tenant-evidence-'+randomUUID();
    const subjectEvidenceRef='subject-evidence-'+randomUUID();
    const subjectRef='mas-subject-'+randomUUID();
    const identityId='dii-identity-'+randomUUID();
    const tenantKeyId='tenant-key-'+randomUUID();
    const subjectKeyId='subject-key-'+randomUUID();
    const roleName='dii_mas_reader_'+randomBytes(8).toString('hex');
    const rolePassword=randomBytes(24).toString('hex');
    const databaseName=new URL(connectionString).pathname.slice(1);
    const tenantPair=generateKeyPairSync('ed25519');
    const subjectPair=generateKeyPairSync('ed25519');
    const now=new Date();
    const issuedAt=now.toISOString();
    const tenantPayload={
      contractVersion:'1',type:'mas.tenant-organisation-binding',tenantId,authorityId,
      organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,issuedAt,
    };
    const subjectPayload={
      contractVersion:'1',type:'mas.subject-link',tenantId,authorityId,subjectRef,
      identityId,actorIdentityId,evidenceRef:subjectEvidenceRef,organisationId,issuedAt,
    };
    let readerPool;
    let roleCreated = false;

    try {
      await admin.query('CREATE SCHEMA IF NOT EXISTS mas_auth');
      await admin.query(`CREATE TABLE IF NOT EXISTS mas_auth.dii_tenant_organisation_bindings (
        tenant_id text NOT NULL, authority_id text NOT NULL, evidence_ref text NOT NULL,
        organisation_id text NOT NULL, actor_identity_id text NOT NULL, key_id text NOT NULL,
        payload jsonb NOT NULL, signature text NOT NULL, status text NOT NULL,
        revoked_at timestamptz, created_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id,authority_id,evidence_ref)
      )`);
      await admin.query(`CREATE TABLE IF NOT EXISTS mas_auth.dii_subject_link_evidence (
        tenant_id text NOT NULL, authority_id text NOT NULL, subject_ref text NOT NULL,
        evidence_ref text NOT NULL, organisation_id text NOT NULL, actor_identity_id text NOT NULL,
        key_id text NOT NULL, payload jsonb NOT NULL, signature text NOT NULL, status text NOT NULL,
        revoked_at timestamptz, created_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id,authority_id,subject_ref,evidence_ref)
      )`);
      await admin.query(`CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_signing_keys (
        key_id text PRIMARY KEY, service_identity text NOT NULL, tenant_id text NOT NULL,
        authority_id text NOT NULL, purpose text NOT NULL, algorithm text NOT NULL,
        public_key_spki_pem text NOT NULL, status text NOT NULL, not_before timestamptz NOT NULL,
        not_after timestamptz, revoked_at timestamptz, created_by text NOT NULL,
        created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL
      )`);
      await admin.query(`CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_kms_key_bindings (
        key_id text PRIMARY KEY, tenant_id text NOT NULL, authority_id text NOT NULL,
        purpose text NOT NULL, kms_key_arn text NOT NULL, status text NOT NULL,
        created_by text NOT NULL, created_at timestamptz NOT NULL,
        activated_at timestamptz, revoked_at timestamptz
      )`);
      await admin.query(`CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_kms_key_binding_admin_events (
        event_id bigserial PRIMARY KEY, key_id text NOT NULL, tenant_id text NOT NULL,
        authority_id text NOT NULL, purpose text NOT NULL, action text NOT NULL,
        actor_identity_id text NOT NULL, occurred_at timestamptz NOT NULL
      )`);
      await admin.query(`CREATE ROLE ${quoteIdentifier(roleName)} LOGIN PASSWORD '${rolePassword}'
        NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT`);
      roleCreated = true;
      await admin.query(`GRANT CONNECT ON DATABASE ${quoteIdentifier(databaseName)} TO ${quoteIdentifier(roleName)}`);
      await admin.query(`GRANT USAGE ON SCHEMA mas_auth TO ${quoteIdentifier(roleName)}`);
      await admin.query(`GRANT SELECT ON mas_auth.dii_tenant_organisation_bindings,
        mas_auth.dii_subject_link_evidence,mas_auth.dii_evidence_signing_keys TO ${quoteIdentifier(roleName)}`);

      await admin.query(
        `INSERT INTO mas_auth.dii_evidence_signing_keys
         (key_id,service_identity,tenant_id,authority_id,purpose,algorithm,public_key_spki_pem,
          status,not_before,not_after,revoked_at,created_by,created_at,updated_at)
         VALUES ($1,'mas',$2,$3,'mas-tenant-organisation-binding','Ed25519',$4,'active',$5,NULL,NULL,$6,$5,$5),
               ($7,'mas',$2,$3,'mas-subject-link','Ed25519',$8,'active',$5,NULL,NULL,$6,$5,$5)`,
        [tenantKeyId,tenantId,authorityId,tenantPair.publicKey.export({type:'spki',format:'pem'}).toString(),
          issuedAt,actorIdentityId,subjectKeyId,subjectPair.publicKey.export({type:'spki',format:'pem'}).toString()],
      );
      await admin.query(
        `INSERT INTO mas_auth.dii_tenant_organisation_bindings
         (tenant_id,authority_id,evidence_ref,organisation_id,actor_identity_id,key_id,payload,signature,status,revoked_at,created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,'active',NULL,$9)`,
        [tenantId,authorityId,tenantEvidenceRef,organisationId,actorIdentityId,tenantKeyId,
          JSON.stringify(tenantPayload),signed(tenantPayload,tenantPair.privateKey),issuedAt],
      );
      await admin.query(
        `INSERT INTO mas_auth.dii_subject_link_evidence
         (tenant_id,authority_id,subject_ref,evidence_ref,organisation_id,actor_identity_id,key_id,payload,signature,status,revoked_at,created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,'active',NULL,$10)`,
        [tenantId,authorityId,subjectRef,subjectEvidenceRef,organisationId,actorIdentityId,subjectKeyId,
          JSON.stringify(subjectPayload),signed(subjectPayload,subjectPair.privateKey),issuedAt],
      );

      const readerUrl=new URL(connectionString);
      readerUrl.username=roleName;
      readerUrl.password=rolePassword;
      class LocalPostgresPool extends Pool {
        constructor(options) { super({ ...options, ssl: false }); readerPool=this; }
      }
      const provider=await createDiiMasSubjectTrustProvider({
        env:{
          IDENTITY_MAS_EVIDENCE_DATABASE_URL:readerUrl.toString(),
          IDENTITY_MAS_EVIDENCE_DATABASE_CA:'-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----',
          IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT:'-----BEGIN CERTIFICATE-----\nTEST-CLIENT\n-----END CERTIFICATE-----',
          IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY:'-----BEGIN PRIVATE KEY-----\nTEST-KEY\n-----END PRIVATE KEY-----',
        },
        PoolClass:LocalPostgresPool,
      });
      try {
        assert.equal(await provider.healthCheck(),true);
        assert.deepEqual(await provider.verifyTenantBindingEvidence({
          tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,operation:'resolve',
        }),{verified:true,tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef});
        assert.deepEqual(await provider.evidenceVerifier.verifyMasSubjectLink({
          tenantId,authorityId,organisationId,actorIdentityId,subjectRef,identityId,evidenceRef:subjectEvidenceRef,
        }),{verified:true,tenantId,authorityId,subjectRef,identityId,actorIdentityId,evidenceRef:subjectEvidenceRef,organisationId});
        await assert.rejects(readerPool.query(
          'UPDATE mas_auth.dii_tenant_organisation_bindings SET status=$1 WHERE tenant_id=$2',
          ['revoked',tenantId],
        ));
        await assert.rejects(readerPool.query(
          'SELECT kms_key_arn FROM mas_auth.dii_evidence_kms_key_bindings WHERE tenant_id=$1',
          [tenantId],
        ));
        await admin.query(
          'UPDATE mas_auth.dii_tenant_organisation_bindings SET status=$1,revoked_at=now() WHERE tenant_id=$2',
          ['revoked',tenantId],
        );
        assert.equal((await provider.verifyTenantBindingEvidence({
          tenantId,authorityId,organisationId,actorIdentityId,evidenceRef:tenantEvidenceRef,operation:'resolve',
        })).verified,false);
        await admin.query(
          'UPDATE mas_auth.dii_evidence_signing_keys SET status=$1,revoked_at=now() WHERE key_id=$2',
          ['revoked',subjectKeyId],
        );
        assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({
          tenantId,authorityId,organisationId,actorIdentityId,subjectRef,identityId,evidenceRef:subjectEvidenceRef,
        })).verified,false);
      } finally {
        await provider.close();
      }
    } finally {
      await admin.query('DROP SCHEMA IF EXISTS mas_auth CASCADE');
      if (roleCreated) {
        await admin.query(`DROP OWNED BY ${quoteIdentifier(roleName)}`);
        await admin.query(`DROP ROLE ${quoteIdentifier(roleName)}`);
      }
      await admin.end();
    }
  });
