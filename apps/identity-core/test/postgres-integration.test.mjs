import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  createPostgresPool, PostgresIdentityRepository, PostgresSessionService, PostgresOrganisationRegistry,
  PostgresApplicationRegistry,
  PostgresServiceIdentityRegistry, PostgresFederationRegistry, PostgresOAuthStateStore,
  PostgresSigningKeyRepository, PostgresAuditEventRepository, PostgresMaintenanceService,
} from '../src/postgres-persistence.mjs';
import { migrate } from '../src/migrations.mjs';
import { createPostgresCustomerMetadataStore, CUSTOMER_POSTGRES_METADATA_SCHEMA } from '../src/postgres-customer-metadata-store.mjs';
import { PostgresMasRequestReplayRegistry } from '../src/postgres-mas-request-replay-registry.mjs';
import { PostgresDiiMasRegistrationRepository } from '../src/postgres-dii-mas-registration-repository.mjs';
import { PostgresDiiProofingDecisionRepository } from '../src/postgres-dii-proofing-decision-repository.mjs';
import { createCustomerPostgresProofingVerifier } from '../adapters/customer-postgres-proofing-verifier.mjs';
import { OpenIdConnectServer } from '../src/oidc-server.mjs';
import { Ed25519SigningKeyStore } from '../src/oauth-signing-keys.mjs';
import { OAuthAuthorizationServer } from '../src/oauth-server.mjs';
import { ProductFederationService } from '../src/product-federation.mjs';
import { IdentityService } from '../src/identity-service.mjs';
import { PostgresAccountDeletionService } from '../src/account-deletion-service.mjs';
import { PostgresMasClientResourceRegistry } from '../src/postgres-mas-client-resource-registry.mjs';
import { PostgresAccountDeletionDryRun } from '../src/account-deletion-dry-run.mjs';

const connectionString=process.env.IDENTITY_TEST_DATABASE_URL;

test('PostgreSQL migration is repeatable and durable adapters preserve identity authority invariants', {skip:!connectionString}, async () => {
  const pool=await createPostgresPool({connectionString});
  try {
    const initialMigration = await migrate(pool);
    assert.equal(typeof initialMigration.applied, 'boolean');
    assert.ok(Array.isArray(initialMigration.versionsApplied));
    assert.ok(initialMigration.version);
    assert.equal((await migrate(pool)).applied,false);

    const replayRegistry = new PostgresMasRequestReplayRegistry(pool, { authorityId: 'mas-postgres-integration' });
    assert.equal(await replayRegistry.healthCheck(), true);
    const replayCreated = Math.floor(Date.now() / 1000);
    const replayInput = {
      keyId: 'mas-integration-key-01',
      correlationId: 'integration-correlation-' + randomBytes(8).toString('hex'),
      signatureCreated: replayCreated,
      signatureExpires: replayCreated + 120,
      rawBody: new TextEncoder().encode('{"integration":"replay-guard"}'),
    };
    const concurrentReplay = await Promise.all([
      replayRegistry.consume(replayInput),
      replayRegistry.consume(replayInput),
    ]);
    assert.equal(concurrentReplay.filter(Boolean).length, 1,
      'PostgreSQL uniqueness must allow exactly one concurrent request consumption');
    assert.equal(await replayRegistry.consume({ ...replayInput, correlationId: replayInput.correlationId + '-other' }), true);
    assert.equal(await replayRegistry.pruneExpired({
      safeBefore: new Date((replayCreated + 121) * 1000),
    }), 2);
    // Eight independent adapters must converge on one durable principal.
    const registrationRef = 'registration-concurrency-' + randomBytes(8).toString('hex');
    const registrationTenant = 'tenant-registration-' + randomBytes(6).toString('hex');
    const registrationClient = 'mas-client-registration-integration';
    const registrationEmail = 'mas-registration-' + randomBytes(8).toString('hex') + '@example.test';
    const registrationInput = {
      tenantId: registrationTenant,
      clientId: registrationClient,
      registrationRequestRef: registrationRef,
      principalType: 'person',
      identity: { email: registrationEmail, displayName: 'MAS Registration Integration' },
    };
    const createPrincipal = async ({ client, input }) => {
      const principalRef = 'mdi_' + randomBytes(16).toString('hex');
      const subjectRef = 'mas_subject_' + randomBytes(16).toString('hex');
      await client.query(
        'INSERT INTO identities(id,email,email_normalized,display_name) VALUES($1,$2,$2,$3)',
        [principalRef, input.identity.email, input.identity.displayName],
      );
      return { principalRef, subjectRef };
    };
    const registrationAdapters = Array.from({ length: 8 }, () =>
      new PostgresDiiMasRegistrationRepository(pool, {
        authorityId: 'mas-postgres-integration',
        createPrincipal,
      }));
    assert.ok(await registrationAdapters[0].healthCheck());
    const registrationResults = await Promise.all(
      registrationAdapters.map(adapter => adapter.registerOrRecover(registrationInput)),
    );
    assert.equal(registrationResults.filter(result => result.status === 'created').length, 1,
      'exactly one PostgreSQL transaction must create the principal');
    assert.equal(registrationResults.filter(result => result.status === 'already_processed').length, 7,
      'the other independent adapters must recover the committed principal');
    assert.equal(new Set(registrationResults.map(result => result.principalRef)).size, 1);
    assert.equal(new Set(registrationResults.map(result => result.subjectRef)).size, 1);
    const registeredIdentity = await pool.query(
      'SELECT id,password_hash FROM identities WHERE email_normalized=$1', [registrationEmail],
    );
    assert.equal(registeredIdentity.rows.length, 1);
    assert.equal(registeredIdentity.rows[0].password_hash, null,
      'MAS-owned registration must not persist a placeholder DII password verifier');

    const changedRegistration = await registrationAdapters[1].registerOrRecover({
      ...registrationInput,
      identity: { ...registrationInput.identity, displayName: 'Changed Registration Payload' },
    });
    assert.equal(changedRegistration.status, 'conflict',
      'the same idempotency key must reject a changed canonical payload');

    const isolatedTenant = await registrationAdapters[2].registerOrRecover({
      ...registrationInput,
      tenantId: registrationTenant + '-other',
      identity: {
        email: 'mas-registration-' + randomBytes(8).toString('hex') + '@example.test',
        displayName: 'Other Tenant Registration',
      },
    });
    assert.equal(isolatedTenant.status, 'created',
      'registration idempotency keys must be isolated across tenants');

    // Customer-owned PostgreSQL proofing decisions are durable, tenant-scoped,
    // idempotent, and guarded by a transaction-level subject version lock.
    const proofingTenant = 'tenant-proofing-' + randomBytes(6).toString('hex');
    const proofingSubject = 'subject-proofing-' + randomBytes(8).toString('hex');
    await pool.query(`CREATE TABLE IF NOT EXISTS dii_test_customer_subject_lifecycle (
      tenant_id text NOT NULL, subject_ref text NOT NULL,
      status text NOT NULL CHECK (status IN ('active','suspended','closed')),
      PRIMARY KEY (tenant_id,subject_ref)
    )`);
    await pool.query('DELETE FROM dii_test_customer_subject_lifecycle WHERE tenant_id IN ($1,$2)',
      [proofingTenant, proofingTenant + '-other']);
    await pool.query(
      'INSERT INTO dii_test_customer_subject_lifecycle(tenant_id,subject_ref,status) VALUES($1,$2,$3),($4,$2,$3)',
      [proofingTenant, proofingSubject, 'active', proofingTenant + '-other'],
    );
    const assertSubjectActive = async ({ client, tenantId, subjectRef }) => {
      const { rows } = await client.query(
        'SELECT status FROM dii_test_customer_subject_lifecycle WHERE tenant_id=$1 AND subject_ref=$2 FOR SHARE',
        [tenantId, subjectRef],
      );
      return rows[0]?.status === 'active';
    };
    const proofingRepository = new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive });
    assert.equal(await proofingRepository.healthCheck(), true);
    const proofingBase = {
      tenantId: proofingTenant,
      subjectRef: proofingSubject,
      evidenceRef: 'evidence-reference-' + randomBytes(8).toString('hex'),
      evidenceDigest: randomBytes(32).toString('hex'),
      decision: 'approved',
      issuer: 'customer-proofing-integration-v1',
      assuranceLevel: 'substantial',
      decidedAt: Math.floor(Date.now() / 1000),
      expectedProofingVersion: 0,
    };
    const proofingAdapters = Array.from({ length: 8 }, () =>
      new PostgresDiiProofingDecisionRepository(pool, { assertSubjectActive }));
    const concurrentProofing = await Promise.allSettled(proofingAdapters.map((adapter, index) =>
      adapter.bindProofingDecision({
        ...proofingBase,
        decisionId: 'proofing-decision-' + index + '-' + randomBytes(5).toString('hex'),
        idempotencyKey: 'proofing-idempotency-' + index + '-' + randomBytes(5).toString('hex'),
      })));
    assert.equal(concurrentProofing.filter(result => result.status === 'fulfilled').length, 1,
      'exactly one concurrent proofing decision may advance the expected version');
    assert.equal(concurrentProofing.filter(result =>
      result.status === 'rejected' && result.reason?.code === 'DII_PROOFING_VERSION_CONFLICT').length, 7,
      'all stale concurrent proofing decisions must fail closed');
    const persistedProofing = await proofingRepository.getProofingDecision({
      tenantId: proofingTenant, subjectRef: proofingSubject,
    });
    assert.equal(persistedProofing.proofingVersion, 1);
    const proofingUpdateCommand = {
      ...proofingBase,
      decisionId: 'proofing-decision-next-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-next-' + randomBytes(6).toString('hex'),
      expectedProofingVersion: 1,
      decision: 'review',
    };
    const proofingUpdate = await proofingRepository.bindProofingDecision(proofingUpdateCommand);
    assert.equal(proofingUpdate.proofingVersion, 2);
    const proofingReplay = await proofingRepository.bindProofingDecision(proofingUpdateCommand);
    assert.deepEqual(proofingReplay, proofingUpdate,
      'an identical retry must recover the original durable receipt');
    await assert.rejects(
      proofingRepository.bindProofingDecision({ ...proofingUpdateCommand, decision: 'approved' }),
      { code: 'DII_IDEMPOTENCY_CONFLICT' },
      'changed payload under an already-used idempotency key must be rejected',
    );

    // The portable verifier must resolve only the current tenant-scoped
    // customer decision and recheck lifecycle state on every invocation.
    const customerProofingVerifier = createCustomerPostgresProofingVerifier({
      repository: proofingRepository,
    });
    const reviewVerification = await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: proofingUpdateCommand.evidenceRef,
    });
    assert.equal(reviewVerification.verified, false,
      'review decisions must never satisfy a proofing verification');
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: 'missing-evidence-reference-0001',
    })).verified, false, 'unknown evidence references must fail closed');
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant + '-other', proofingReference: proofingUpdateCommand.evidenceRef,
    })).verified, false, 'evidence references must not cross tenant boundaries');

    const approvedVerificationCommand = {
      ...proofingBase,
      decisionId: 'proofing-decision-verified-' + randomBytes(6).toString('hex'),
      evidenceRef: 'evidence-reference-approved-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-verified-' + randomBytes(6).toString('hex'),
      expectedProofingVersion: 2,
      decision: 'approved',
    };
    await proofingRepository.bindProofingDecision(approvedVerificationCommand);
    const approvedVerification = await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: approvedVerificationCommand.evidenceRef,
    });
    assert.equal(approvedVerification.verified, true);
    assert.equal(approvedVerification.subject, proofingSubject);
    assert.equal(approvedVerification.assuranceLevel, 'substantial');

    const rejectedVerificationCommand = {
      ...approvedVerificationCommand,
      decisionId: 'proofing-decision-rejected-' + randomBytes(6).toString('hex'),
      evidenceRef: 'evidence-reference-rejected-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-rejected-' + randomBytes(6).toString('hex'),
      expectedProofingVersion: 3,
      decision: 'rejected',
    };
    await proofingRepository.bindProofingDecision(rejectedVerificationCommand);
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: rejectedVerificationCommand.evidenceRef,
    })).verified, false, 'rejected decisions must fail closed');

    const activeAgainVerificationCommand = {
      ...approvedVerificationCommand,
      decisionId: 'proofing-decision-active-' + randomBytes(6).toString('hex'),
      evidenceRef: 'evidence-reference-active-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-active-' + randomBytes(6).toString('hex'),
      expectedProofingVersion: 4,
    };
    await proofingRepository.bindProofingDecision(activeAgainVerificationCommand);
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: activeAgainVerificationCommand.evidenceRef,
    })).verified, true);
    await pool.query(
      'UPDATE dii_test_customer_subject_lifecycle SET status=$3 WHERE tenant_id=$1 AND subject_ref=$2',
      [proofingTenant, proofingSubject, 'suspended'],
    );
    await assert.rejects(
      proofingRepository.bindProofingDecision({
        ...proofingBase,
        decisionId: 'proofing-decision-suspended-' + randomBytes(6).toString('hex'),
        idempotencyKey: 'proofing-idempotency-suspended-' + randomBytes(6).toString('hex'),
        expectedProofingVersion: 5,
      }),
      { code: 'DII_SUBJECT_NOT_ACTIVE' },
      'a suspended customer subject must not accept a new proofing decision',
    );
    assert.equal((await proofingRepository.getProofingDecision({
      tenantId: proofingTenant, subjectRef: proofingSubject,
    })).proofingVersion, 5);
    const proofingAuditCount = await pool.query(
      'SELECT count(*)::int AS count FROM dii_proofing_decision_audit WHERE tenant_id=$1 AND subject_ref=$2',
      [proofingTenant, proofingSubject],
    );
    assert.equal(proofingAuditCount.rows[0].count, 5,
      'rejected proofing on a suspended subject must not append an audit receipt');
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: activeAgainVerificationCommand.evidenceRef,
    })).verified, false, 'a suspended customer subject must invalidate previously approved proofing');

    // Serialize an approved proofing write against a concurrent customer lifecycle suspension.
    // The proofing transaction holds the lifecycle row FOR SHARE until its decision/audit commit;
    // suspension then wins the next state transition and invalidates the newly approved reference.
    await pool.query(
      'UPDATE dii_test_customer_subject_lifecycle SET status=$3 WHERE tenant_id=$1 AND subject_ref=$2',
      [proofingTenant, proofingSubject, 'active'],
    );
    let proofingLifecycleLockAcquired;
    let releaseProofingLifecycleLock;
    const proofingLockAcquired = new Promise(resolve => { proofingLifecycleLockAcquired = resolve; });
    const proofingLockGate = new Promise(resolve => { releaseProofingLifecycleLock = resolve; });
    const racingProofingRepository = new PostgresDiiProofingDecisionRepository(pool, {
      assertSubjectActive: async ({ client, tenantId, subjectRef }) => {
        const { rows } = await client.query(
          'SELECT status FROM dii_test_customer_subject_lifecycle WHERE tenant_id=$1 AND subject_ref=$2 FOR SHARE',
          [tenantId, subjectRef],
        );
        proofingLifecycleLockAcquired();
        await proofingLockGate;
        return rows[0]?.status === 'active';
      },
    });
    const racingDecision = {
      ...proofingBase,
      decisionId: 'proofing-decision-race-' + randomBytes(6).toString('hex'),
      evidenceRef: 'evidence-reference-race-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-race-' + randomBytes(6).toString('hex'),
      expectedProofingVersion: 5,
    };
    const pendingProofingWrite = racingProofingRepository.bindProofingDecision(racingDecision);
    await proofingLockAcquired;
    const pendingSuspension = pool.query(
      'UPDATE dii_test_customer_subject_lifecycle SET status=$3 WHERE tenant_id=$1 AND subject_ref=$2',
      [proofingTenant, proofingSubject, 'suspended'],
    );
    releaseProofingLifecycleLock();
    const racingDecisionResult = await pendingProofingWrite;
    await pendingSuspension;
    assert.equal(racingDecisionResult.proofingVersion, 6,
      'the proofing write that acquired the lifecycle lock first must commit before suspension');
    assert.equal((await customerProofingVerifier.verify({
      tenantId: proofingTenant, proofingReference: racingDecision.evidenceRef,
    })).verified, false,
    'a proofing decision committed before suspension must no longer verify after suspension commits');

    const otherTenantProofing = await proofingRepository.bindProofingDecision({
      ...proofingBase,
      tenantId: proofingTenant + '-other',
      decisionId: 'proofing-decision-other-' + randomBytes(6).toString('hex'),
      idempotencyKey: 'proofing-idempotency-other-' + randomBytes(6).toString('hex'),
    });
    assert.equal(otherTenantProofing.proofingVersion, 1,
      'the same subject reference in another tenant has an independent version');

    await pool.query('DROP TABLE IF EXISTS dii_test_customer_subject_lifecycle');
    await pool.query(`TRUNCATE dii_proofing_decision_audit,dii_proofing_decision_idempotency,dii_proofing_decisions,
      federation_token_revocations,federation_resources,oauth_token_revocations,
      oauth_signing_keys,oauth_consents,oauth_authorization_codes,service_identities,
      organisation_memberships,organisations,applications,identity_sessions,identity_audit_events,
      identities CASCADE`);

    const identities=new PostgresIdentityRepository(pool);
    const owner=await identities.create({email:'owner@example.test',displayName:'Owner',passwordHash:'scrypt$test'});
    await assert.rejects(pool.query("INSERT INTO identities(id,email,email_normalized,display_name,password_hash) VALUES('mdi_invalid','BAD@example.test','BAD@example.test','Bad','hash')"),{code:'23514'});
    const member=await identities.create({email:'member@example.test',displayName:'Member',passwordHash:'scrypt$test'});
    assert.equal((await identities.findByEmail('owner@example.test')).id,owner.id);
    await assert.rejects(identities.create({email:'owner@example.test',displayName:'Duplicate',passwordHash:'scrypt$test'}),{code:'IDENTITY_EXISTS'});
    assert.equal((await identities.updateProfile(owner.id,{displayName:'Owner Updated'})).displayName,'Owner Updated');

    const sessions=new PostgresSessionService(pool,{ttlSeconds:600});
    await assert.rejects(pool.query('INSERT INTO identity_sessions(token_hash,identity_id,expires_at) VALUES($1,$2,now()+interval \'1 hour\')',[Buffer.alloc(1),owner.id]),{code:'23514'});
    const session=await sessions.create(owner.id);
    assert.equal((await sessions.get(session.token)).identityId,owner.id);
    assert.equal((await new PostgresSessionService(pool).get(session.token)).identityId,owner.id);
    const stored=await pool.query('SELECT token_hash FROM identity_sessions WHERE identity_id=$1',[owner.id]);
    assert.notEqual(stored.rows[0].token_hash.toString('hex'),session.token);
    assert.equal(await sessions.revoke(session.token),true);
    assert.equal(await sessions.get(session.token),null);
    const second=await sessions.create(owner.id);
    assert.equal(await sessions.revokeAllForIdentity(owner.id),1);
    assert.equal(await sessions.get(second.token),null);
    const activeAgain=await sessions.create(owner.id);
    assert.equal((await identities.setStatus(owner.id,'suspended')).status,'suspended');
    assert.equal(await sessions.get(activeAgain.token),null);
    await assert.rejects(sessions.create(owner.id),{code:'IDENTITY_NOT_ACTIVE'});

    // Race session creation against suspension. The identity-row lock in both
    // operations must serialize them: either creation is rejected, or the
    // newly-created session is revoked by the suspension transaction.
    assert.equal((await identities.setStatus(owner.id,'active')).status,'active');
    const racedCreation=await Promise.allSettled([
      sessions.create(owner.id),
      identities.setStatus(owner.id,'suspended'),
    ]);
    assert.equal(racedCreation[1].status,'fulfilled');
    assert.equal(racedCreation[1].value.status,'suspended');
    if(racedCreation[0].status==='fulfilled'){
      assert.equal(await sessions.get(racedCreation[0].value.token),null,
        'a session created concurrently with suspension must not survive it');
    }else{
      assert.equal(racedCreation[0].reason?.code,'IDENTITY_NOT_ACTIVE',
        'session creation must fail when suspension wins the identity lock');
    }
    assert.equal((await identities.setStatus(owner.id,'active')).status,'active');
    const postReactivation=await sessions.create(owner.id);
    assert.equal((await sessions.get(postReactivation.token)).identityId,owner.id);
    assert.equal(await sessions.get(activeAgain.token),null);

    const applications=new PostgresApplicationRegistry(pool);
    const created=await applications.create({ownerIdentityId:owner.id,name:'Admin API',type:'confidential',redirectUris:['https://admin.example.test/callback'],scopes:['openid']});
    assert.ok(await applications.authenticate(created.application.clientId,created.clientSecret));
    const appHash=await pool.query('SELECT secret_hash FROM applications WHERE client_id=$1',[created.application.clientId]);
    assert.notEqual(appHash.rows[0].secret_hash.toString('hex'),created.clientSecret);
    const rotated=await applications.rotate(created.application.clientId,owner.id);
    assert.equal(await applications.authenticate(created.application.clientId,created.clientSecret),null);
    assert.ok(await applications.authenticate(created.application.clientId,rotated.clientSecret));

    const organisations=new PostgresOrganisationRegistry(pool);
    await identities.setStatus(owner.id,'suspended');
    assert.equal(await applications.authenticate(created.application.clientId,rotated.clientSecret),null);
    await assert.rejects(organisations.create({name:'Blocked while suspended',ownerIdentityId:owner.id}),{code:'23514'});
    await identities.setStatus(owner.id,'active');
    assert.ok(await applications.authenticate(created.application.clientId,rotated.clientSecret));

    const org=await organisations.create({name:'Metadusk Test Org',ownerIdentityId:owner.id});
    assert.equal((await organisations.membership(org.id,owner.id)).role,'owner');

    const masClientResources = new PostgresMasClientResourceRegistry(pool, { authorityId: 'mas-integration-authority' });
    const masBinding = await masClientResources.bind({
      tenantId: 'tenant-integration-a', clientId: created.application.clientId,
      audience: 'https://api.integration.example.test',
      resource: 'https://api.integration.example.test/contracts',
      organisationId: org.id, actorIdentityId: owner.id,
    });
    assert.equal(masBinding.status, 'active');
    assert.equal((await masClientResources.resolve({
      tenantId: 'tenant-integration-a', clientId: created.application.clientId,
      audience: 'https://api.integration.example.test',
      resource: 'https://api.integration.example.test/contracts',
    })).organisationId, org.id);
    assert.equal(await masClientResources.resolve({
      tenantId: 'tenant-integration-b', clientId: created.application.clientId,
      audience: 'https://api.integration.example.test',
      resource: 'https://api.integration.example.test/contracts',
    }), null);
    assert.equal(await masClientResources.revoke({
      tenantId: 'tenant-integration-a', clientId: created.application.clientId,
      audience: 'https://api.integration.example.test',
      resource: 'https://api.integration.example.test/contracts',
      actorIdentityId: owner.id, reasonCode: 'integration_test',
    }), true);
    assert.equal((await masClientResources.resolve({
      tenantId: 'tenant-integration-a', clientId: created.application.clientId,
      audience: 'https://api.integration.example.test',
      resource: 'https://api.integration.example.test/contracts',
    })).status, 'inactive');
    await assert.rejects(pool.query('DELETE FROM organisation_memberships WHERE organisation_id=$1 AND identity_id=$2',[org.id,owner.id]),{code:'23503'});
    await assert.rejects(pool.query("UPDATE organisation_memberships SET role='admin' WHERE organisation_id=$1 AND identity_id=$2",[org.id,owner.id]),{code:'55000'});
    assert.equal((await organisations.addMember(org.id,member.id,'developer')).role,'developer');
    assert.equal((await organisations.updateRole(org.id,member.id,'admin')).role,'admin');
    await assert.rejects(organisations.updateRole(org.id,owner.id,'admin'),{code:'OWNER_ROLE_PROTECTED'});
    await assert.rejects(organisations.removeMember(org.id,owner.id),{code:'OWNER_ROLE_PROTECTED'});
    assert.equal(await organisations.removeMember(org.id,member.id),true);

    const serviceIdentities=new PostgresServiceIdentityRegistry(pool);
    const deletion=new PostgresAccountDeletionService(pool);
    const service=await serviceIdentities.create({organisationId:org.id,name:'Build Agent',scopes:['applications:manage']});
    assert.ok(await serviceIdentities.authenticate(service.serviceIdentity.id,service.clientSecret));
    await assert.rejects(deletion.request(owner.id, { requestId: 'owner-delete-with-service-identity' }), {
      code: 'ACCOUNT_DELETION_OWNERSHIP_BLOCKED',
    });
    assert.ok(await serviceIdentities.authenticate(service.serviceIdentity.id,service.clientSecret),
      'an owned organisation and its service identity must remain intact when owner deletion is blocked');
    const rotatedService=await serviceIdentities.rotate(service.serviceIdentity.id,org.id);
    assert.equal(await serviceIdentities.authenticate(service.serviceIdentity.id,service.clientSecret),null);
    assert.ok(await serviceIdentities.authenticate(service.serviceIdentity.id,rotatedService.clientSecret));
    assert.equal(await serviceIdentities.revoke(service.serviceIdentity.id,org.id),true);
    assert.equal(await serviceIdentities.authenticate(service.serviceIdentity.id,rotatedService.clientSecret),null);


    const signingKeyRepository=new PostgresSigningKeyRepository(pool),publicJwk=new Ed25519SigningKeyStore().jwks().keys[0];
    await assert.rejects(pool.query('INSERT INTO oauth_signing_keys(kid,public_jwk,private_key_reference,status) VALUES($1,$2::jsonb,$3,\'retiring\')',['mdi_kid_private_test',JSON.stringify({...publicJwk,kid:'mdi_kid_private_test',d:'not-a-real-private-key'}),'kms://metadusk/identity/test-key-private']),{code:'23514'});
    await assert.rejects(pool.query('INSERT INTO oauth_signing_keys(kid,public_jwk,private_key_reference,status) VALUES($1,$2::jsonb,$3,\'retiring\')',['mdi_kid_symmetric_test',JSON.stringify({...publicJwk,kid:'mdi_kid_symmetric_test',k:'not-a-real-symmetric-key'}),'kms://metadusk/identity/test-key-symmetric']),{code:'23514'});
    await assert.rejects(signingKeyRepository.create({kid:'mdi_kid_symmetric_test',publicJwk:{...publicJwk,k:'not-a-real-symmetric-key'},privateKeyReference:'kms://metadusk/identity/test-key-symmetric'}),/valid public Ed25519 JWK/);
    await assert.rejects(pool.query('INSERT INTO oauth_signing_keys(kid,public_jwk,private_key_reference,status) VALUES($1,$2::jsonb,$3,\'retiring\')',['mdi_kid_wrong_alg_test',JSON.stringify({...publicJwk,kid:'mdi_kid_wrong_alg_test',alg:'HS256'}),'kms://metadusk/identity/test-key-wrong-alg']),{code:'23514'});
    await assert.rejects(pool.query('INSERT INTO oauth_signing_keys(kid,public_jwk,private_key_reference,status) VALUES($1,$2::jsonb,$3,\'retiring\')',['mdi_kid_mismatch_test',JSON.stringify({...publicJwk,kid:'mdi_kid_another_key'}),'kms://metadusk/identity/test-key-mismatch']),{code:'23514'});
    const publicJwkB=new Ed25519SigningKeyStore().jwks().keys[0];
    const keyA=await signingKeyRepository.create({kid:publicJwk.kid,publicJwk,privateKeyReference:'kms://metadusk/identity/test-key-a'});
    const keyB=await signingKeyRepository.create({kid:publicJwkB.kid,publicJwk:publicJwkB,privateKeyReference:'kms://metadusk/identity/test-key-b'});
    assert.equal(keyA.publicJwk.d,undefined);
    assert.equal((await signingKeyRepository.activate(keyA.kid)).status,'active');
    assert.equal((await signingKeyRepository.activate(keyB.kid)).status,'active');
    assert.equal((await signingKeyRepository.find(keyA.kid)).status,'retiring');
    assert.equal((await signingKeyRepository.revoke(keyA.kid)).status,'revoked');

    const audit=new PostgresAuditEventRepository(pool);
    await assert.rejects(pool.query("INSERT INTO identity_audit_events(event_type,metadata) VALUES('identity.test','[]'::jsonb)"),{code:'23514'});
    const auditEvent=await audit.append({actorIdentityId:owner.id,eventType:'identity.profile.updated',subjectType:'identity',subjectId:owner.id,requestId:'req_test_1',metadata:{source:'integration-test'}});
    assert.equal((await audit.listForSubject('identity',owner.id,{limit:10}))[0].eventId,auditEvent.eventId);
    await assert.rejects(pool.query('UPDATE identity_audit_events SET event_type=$1 WHERE event_id=$2',['tampered',auditEvent.eventId]),{code:'55000'});

    const stateStore=new PostgresOAuthStateStore(pool),keys=new Ed25519SigningKeyStore();
    await stateStore.saveConsent(owner.id,created.application.clientId,['openid','profile']);
    await identities.setStatus(owner.id,'suspended');
    assert.deepEqual(await stateStore.getConsent(owner.id,created.application.clientId),[]);
    await identities.setStatus(owner.id,'active');
    await stateStore.saveConsent(owner.id,created.application.clientId,['openid']);
    assert.deepEqual(await stateStore.getConsent(owner.id,created.application.clientId),['openid']);
    const oidcA=new OpenIdConnectServer({applicationRegistry:applications,identityService:new IdentityService(identities),signingKeys:keys,issuer:'https://identity.example.test',stateStore});
    const verifier='v'.repeat(43),challenge=(await import('node:crypto')).createHash('sha256').update(verifier).digest('base64url');
    const inactiveNow=Math.floor(Date.now()/1000);
    await identities.setStatus(owner.id,'suspended');
    await assert.rejects(stateStore.saveConsent(owner.id,created.application.clientId,['openid']),{code:'IDENTITY_NOT_ACTIVE'});
    await assert.rejects(stateStore.createPending(Buffer.alloc(32,0x91),{identityId:owner.id,authTime:new Date().toISOString(),clientId:created.application.clientId,createdAt:inactiveNow},inactiveNow+300),{code:'IDENTITY_NOT_ACTIVE'});
    await assert.rejects(stateStore.createAuthorizationCode(Buffer.alloc(32,0x92),{clientId:created.application.clientId,identityId:owner.id,redirectUri:created.application.redirectUris[0],scopes:['openid'],codeChallenge:challenge,nonce:'inactive-identity-nonce',authTime:inactiveNow,expiresAt:inactiveNow+300}),{code:'IDENTITY_NOT_ACTIVE'});
    await assert.rejects(stateStore.recordIssuedToken('inactive-identity-token',owner.id,created.application.clientId,inactiveNow+300),{code:'IDENTITY_NOT_ACTIVE'});
    await identities.setStatus(owner.id,'active');

    const oauth=new OAuthAuthorizationServer({applicationRegistry:applications,serviceIdentityRegistry:serviceIdentities,signingKeys:keys,issuer:'https://identity.example.test',audiences:['metadusk-platform'],revocationStore:stateStore});
    const preSuspensionClientToken=await oauth.issueClientCredentials({clientId:created.application.clientId,clientSecret:rotated.clientSecret});
    assert.ok(await oauth.validateAsync(preSuspensionClientToken.access_token));
    await identities.setStatus(owner.id,'suspended');
    assert.equal(await oauth.validateAsync(preSuspensionClientToken.access_token),null);
    await identities.setStatus(owner.id,'active');
    assert.equal(await oauth.validateAsync(preSuspensionClientToken.access_token),null);
    const postReactivationClientToken=await oauth.issueClientCredentials({clientId:created.application.clientId,clientSecret:rotated.clientSecret});
    assert.ok(await oauth.validateAsync(postReactivationClientToken.access_token));
    const tokenService=await serviceIdentities.create({organisationId:org.id,name:'Token Agent',scopes:['applications:manage']});
    const serviceAccess=await oauth.issueClientCredentials({clientId:tokenService.serviceIdentity.id,clientSecret:tokenService.clientSecret,scope:'applications:manage'});
    const serviceClaims=await oauth.validateAsync(serviceAccess.access_token);
    assert.equal(serviceClaims.token_use,'service_access');
    assert.equal(serviceClaims.organisation_id,org.id);
    assert.equal(serviceClaims.sub,tokenService.serviceIdentity.id);
    const narrowedService=await serviceIdentities.updateScopes(tokenService.serviceIdentity.id,org.id,['organisation:read']);
    assert.deepEqual(narrowedService.scopes,['organisation:read']);
    assert.equal(await oauth.validateAsync(serviceAccess.access_token),null);
    await identities.setStatus(owner.id,'suspended');
    assert.equal(await oauth.validateAsync(serviceAccess.access_token),null);
    await identities.setStatus(owner.id,'active');
    assert.equal(await oauth.validateAsync(serviceAccess.access_token),null);
    const reissuedServiceAccess=await oauth.issueClientCredentials({clientId:tokenService.serviceIdentity.id,clientSecret:tokenService.clientSecret,scope:'organisation:read'});
    assert.ok(await oauth.validateAsync(reissuedServiceAccess.access_token));
    await serviceIdentities.revoke(tokenService.serviceIdentity.id,org.id);
    assert.equal(await oauth.validateAsync(reissuedServiceAccess.access_token),null);
    const request=await oidcA.beginAuthorization({identityId:owner.id,authTime:new Date().toISOString(),clientId:created.application.clientId,redirectUri:created.application.redirectUris[0],scope:'openid profile offline_access',state:'state-value-123456',nonce:'nonce-value-123456',codeChallenge:challenge});
    assert.equal(request.consent_required,true);
    const oidcB=new OpenIdConnectServer({applicationRegistry:applications,identityService:new IdentityService(identities),signingKeys:keys,issuer:'https://identity.example.test',stateStore});
    await assert.rejects(oidcB.completeConsent({identityId:member.id,consentRequestId:request.consent_request_id,decision:'approve'}),{code:'INVALID_CONSENT'});
    const approved=await oidcB.completeConsent({identityId:owner.id,consentRequestId:request.consent_request_id,decision:'approve'});
    const consentInventory=await stateStore.listConsents(owner.id);
    assert.equal(consentInventory.some(item=>item.clientId===created.application.clientId&&item.clientName==='Admin API'),true);
    const code=new URL(approved.redirect_url).searchParams.get('code');
    const oidcC=new OpenIdConnectServer({applicationRegistry:applications,identityService:new IdentityService(identities),signingKeys:keys,issuer:'https://identity.example.test',stateStore});
    await assert.rejects(oidcC.exchangeCode({code,clientId:created.application.clientId,clientSecret:rotated.clientSecret,redirectUri:'https://wrong.example.test/callback',codeVerifier:verifier}),{code:'INVALID_GRANT'});
    await assert.rejects(oidcC.exchangeCode({code,clientId:created.application.clientId,clientSecret:rotated.clientSecret,redirectUri:created.application.redirectUris[0],codeVerifier:'z'.repeat(43)}),{code:'INVALID_GRANT'});
    const tokens=await oidcC.exchangeCode({code,clientId:created.application.clientId,clientSecret:rotated.clientSecret,redirectUri:created.application.redirectUris[0],codeVerifier:verifier});
    assert.equal((await oidcC.userInfo(tokens.access_token)).sub,owner.id);
    const oidcAfterRestart=new OpenIdConnectServer({applicationRegistry:applications,identityService:new IdentityService(identities),signingKeys:keys,issuer:'https://identity.example.test',stateStore});
    assert.equal((await oidcAfterRestart.userInfo(tokens.access_token)).sub,owner.id);
    assert.equal(typeof tokens.refresh_token,'string');
    const refreshed=await oidcAfterRestart.exchangeRefreshToken({refreshToken:tokens.refresh_token,clientId:created.application.clientId,clientSecret:rotated.clientSecret});
    assert.notEqual(refreshed.refresh_token,tokens.refresh_token);
    assert.equal((await oidcAfterRestart.userInfo(refreshed.access_token)).sub,owner.id);
    await assert.rejects(oidcAfterRestart.exchangeRefreshToken({refreshToken:tokens.refresh_token,clientId:created.application.clientId,clientSecret:rotated.clientSecret}),{code:'INVALID_GRANT'});
    assert.equal(await oidcAfterRestart.validateAccessToken(refreshed.access_token),null);
    const secondAuthorization=await oidcAfterRestart.beginAuthorization({identityId:owner.id,authTime:new Date().toISOString(),clientId:created.application.clientId,redirectUri:created.application.redirectUris[0],scope:'openid profile offline_access',state:'state-value-654321',nonce:'nonce-value-654321',codeChallenge:challenge});
    assert.equal(secondAuthorization.consent_required,false);
    const singleUseCode=new URL(secondAuthorization.redirect_url).searchParams.get('code');
    const redemption=await Promise.allSettled([1,2].map(()=>oidcAfterRestart.exchangeCode({code:singleUseCode,clientId:created.application.clientId,clientSecret:rotated.clientSecret,redirectUri:created.application.redirectUris[0],codeVerifier:verifier})));
    assert.equal(redemption.filter(result=>result.status==='fulfilled').length,1);
    assert.equal(redemption.filter(result=>result.status==='rejected'&&result.reason.code==='INVALID_GRANT').length,1);
    const secondTokens=redemption.find(result=>result.status==='fulfilled').value;
    assert.equal(typeof secondTokens.refresh_token,'string');

    const clientToken=await oauth.issueClientCredentials({clientId:created.application.clientId,clientSecret:rotated.clientSecret});
    assert.equal((await oauth.introspectAsync(clientToken.access_token,created.application.clientId)).active,true);
    assert.equal(await oauth.revokeAsync(clientToken.access_token,created.application.clientId),true);
    assert.equal((await oauth.introspectAsync(clientToken.access_token,created.application.clientId)).active,false);
    const federationForTokens=new PostgresFederationRegistry(pool);
    const federationService=new ProductFederationService({registry:federationForTokens,applications,identities:new IdentityService(identities),oidcServer:oidcAfterRestart,signingKeys:keys,issuer:'https://identity.example.test',revocationStore:stateStore});
    const tokenResource=await federationService.createResource({ownerIdentityId:owner.id,name:'Durable test resource',audience:'https://durable-resource.example.test/',clientIds:[created.application.clientId],scopes:['contracts:read']});
    const delegated=await federationService.exchange({clientId:created.application.clientId,clientSecret:rotated.clientSecret,subjectToken:secondTokens.access_token,audience:tokenResource.audience,scope:'contracts:read'});
    assert.ok(await federationService.validate(delegated.access_token,{audience:tokenResource.audience,scope:'contracts:read'}));
    assert.equal(await federationService.revokeAsync(delegated.access_token,created.application.clientId),true);
    assert.equal(await federationService.validate(delegated.access_token,{audience:tokenResource.audience}),null);

    const preReplacementToken=await federationService.exchange({clientId:created.application.clientId,clientSecret:rotated.clientSecret,subjectToken:secondTokens.access_token,audience:tokenResource.audience,scope:'contracts:read'});
    assert.ok(await federationService.validate(preReplacementToken.access_token,{audience:tokenResource.audience}));
    assert.equal(await federationForTokens.revoke(tokenResource.id,owner.id),true);
    const replacementTokenResource=await federationService.createResource({ownerIdentityId:owner.id,name:'Replacement durable resource',audience:tokenResource.audience,clientIds:[created.application.clientId],scopes:['contracts:read']});
    assert.notEqual(replacementTokenResource.id,tokenResource.id);
    assert.equal(await federationService.validate(preReplacementToken.access_token,{audience:tokenResource.audience}),null);

    await applications.updateScopes(created.application.clientId,owner.id,['openid','organisation:read']);
    const scopedAuthorization=await oidcAfterRestart.beginAuthorization({identityId:owner.id,authTime:new Date().toISOString(),clientId:created.application.clientId,redirectUri:created.application.redirectUris[0],scope:'openid offline_access organisation:read',state:'scope-state-987654',nonce:'scope-nonce-987654',codeChallenge:challenge});
    assert.equal(scopedAuthorization.consent_required,true);
    const scopedApproval=await oidcAfterRestart.completeConsent({identityId:owner.id,consentRequestId:scopedAuthorization.consent_request_id,decision:'approve'});
    const scopedCode=new URL(scopedApproval.redirect_url).searchParams.get('code');
    const scopedTokens=await oidcAfterRestart.exchangeCode({code:scopedCode,clientId:created.application.clientId,clientSecret:rotated.clientSecret,redirectUri:created.application.redirectUris[0],codeVerifier:verifier});
    await applications.updateScopes(created.application.clientId,owner.id,['openid']);
    await assert.rejects(oidcAfterRestart.userInfo(scopedTokens.access_token),{code:'INVALID_TOKEN'});
    await assert.rejects(oidcAfterRestart.exchangeRefreshToken({refreshToken:scopedTokens.refresh_token,clientId:created.application.clientId,clientSecret:rotated.clientSecret}),{code:'INVALID_GRANT'});

    assert.equal(await oidcAfterRestart.revokeConsent(owner.id,created.application.clientId),false,'scope updates already revoke the prior consent grant');
    await assert.rejects(oidcAfterRestart.exchangeRefreshToken({refreshToken:secondTokens.refresh_token,clientId:created.application.clientId,clientSecret:rotated.clientSecret}),{code:'INVALID_GRANT'});
    await assert.rejects(oidcAfterRestart.userInfo(secondTokens.access_token),{code:'INVALID_TOKEN'});
    assert.equal((await oidcAfterRestart.beginAuthorization({identityId:owner.id,authTime:new Date().toISOString(),clientId:created.application.clientId,redirectUri:created.application.redirectUris[0],scope:'openid profile',state:'state-value-654321',nonce:'nonce-value-654321',codeChallenge:challenge})).consent_required,true);

    const federation=new PostgresFederationRegistry(pool);
    const resource=await federation.create({ownerIdentityId:owner.id,name:'TradeMate API',audience:'https://api.trademate.example',clientIds:[created.application.clientId],scopes:['contracts:read']});
    assert.equal((await federation.findByAudience(resource.audience)).id,resource.id);
    await assert.rejects(federation.create({ownerIdentityId:owner.id,name:'Duplicate API',audience:resource.audience,clientIds:[created.application.clientId],scopes:['contracts:read']}),{code:'RESOURCE_AUDIENCE_EXISTS'});
    assert.equal(await federation.revoke(resource.id,owner.id),true);
    const replacement=await federation.create({ownerIdentityId:owner.id,name:'Replacement API',audience:resource.audience,clientIds:[created.application.clientId],scopes:['contracts:read']});
    assert.equal((await federation.findByAudience(resource.audience)).id,replacement.id);

    const revocableApp=await applications.create({ownerIdentityId:owner.id,name:'Revocation Test Client',type:'confidential',redirectUris:['https://revocation.example.test/callback'],scopes:['openid']});
    const versionedApp=await applications.create({ownerIdentityId:owner.id,name:'Refresh Version Client',type:'confidential',redirectUris:['https://refresh-version.example.test/callback'],scopes:['openid']});
    await stateStore.saveConsent(owner.id,versionedApp.application.clientId,['openid']);
    const versionedRefresh='r'.repeat(43),versionedRefreshHash=(await import('node:crypto')).createHash('sha256').update(versionedRefresh).digest();
    await stateStore.createRefreshToken({tokenHash:versionedRefreshHash,familyId:'refresh-client-version-family',identityId:owner.id,clientId:versionedApp.application.clientId,scopes:['openid'],authTime:Math.floor(Date.now()/1000),expiresAt:Math.floor(Date.now()/1000)+3600,clientVersion:versionedApp.application.tokenVersion});
    const rotatedVersionedApp=await applications.rotate(versionedApp.application.clientId,owner.id);
    await assert.rejects(oidcAfterRestart.exchangeRefreshToken({refreshToken:versionedRefresh,clientId:versionedApp.application.clientId,clientSecret:rotatedVersionedApp.clientSecret}),{code:'INVALID_GRANT'});
    const revocationOAuth=new OAuthAuthorizationServer({applicationRegistry:applications,signingKeys:keys,issuer:'https://identity.example.test',audiences:['metadusk-platform'],revocationStore:stateStore});
    const liveClientToken=await revocationOAuth.issueClientCredentials({clientId:revocableApp.application.clientId,clientSecret:revocableApp.clientSecret});
    assert.equal((await revocationOAuth.introspectAsync(liveClientToken.access_token,revocableApp.application.clientId)).active,true);
    await stateStore.saveConsent(owner.id,revocableApp.application.clientId,['openid']);
    const revocableRefreshHash=Buffer.alloc(32,0x33),revocableRefreshFamily='revocable-client-family';
    await stateStore.createRefreshToken({tokenHash:revocableRefreshHash,familyId:revocableRefreshFamily,identityId:owner.id,clientId:revocableApp.application.clientId,scopes:['openid'],authTime:Math.floor(Date.now()/1000),expiresAt:Math.floor(Date.now()/1000)+3600,jti:'revocable-refresh-access',accessExpiresAt:Math.floor(Date.now()/1000)+300});
    await stateStore.createPending(Buffer.from('aa'.repeat(32),'hex'),{identityId:owner.id,authTime:new Date().toISOString(),clientId:revocableApp.application.clientId,createdAt:Math.floor(Date.now()/1000)},Math.floor(Date.now()/1000)+300);
    await stateStore.createAuthorizationCode(Buffer.from('bb'.repeat(32),'hex'),{clientId:revocableApp.application.clientId,identityId:owner.id,redirectUri:'https://revocation.example.test/callback',scopes:['openid'],codeChallenge:challenge,nonce:'revocation-nonce',authTime:Math.floor(Date.now()/1000),expiresAt:Math.floor(Date.now()/1000)+300});
    await stateStore.recordIssuedToken('issued-revocation-test',owner.id,revocableApp.application.clientId,Math.floor(Date.now()/1000)+300);
    assert.equal(await applications.revoke(revocableApp.application.clientId,owner.id),true);
    assert.equal(await applications.authenticate(revocableApp.application.clientId,revocableApp.clientSecret),null);
    assert.equal((await revocationOAuth.introspectAsync(liveClientToken.access_token,revocableApp.application.clientId)).active,false);
    assert.equal(await stateStore.isTokenRevoked('issued-revocation-test'),true);
    assert.equal((await pool.query('SELECT revoked_at FROM oauth_refresh_tokens WHERE token_hash=$1',[revocableRefreshHash])).rows[0].revoked_at!==null,true);
    assert.equal(await stateStore.isTokenRevoked('revocable-refresh-access'),true);
    assert.equal((await pool.query('SELECT revoked_at FROM oauth_consents WHERE identity_id=$1 AND client_id=$2',[owner.id,revocableApp.application.clientId])).rows[0].revoked_at!==null,true);
    assert.equal((await pool.query('SELECT count(*)::int AS count FROM oauth_pending_consents WHERE client_id=$1',[revocableApp.application.clientId])).rows[0].count,0);
    assert.equal((await pool.query('SELECT count(*)::int AS count FROM oauth_authorization_codes WHERE client_id=$1 AND redeemed_at IS NULL',[revocableApp.application.clientId])).rows[0].count,0);

    await pool.query('TRUNCATE identity_sessions,oauth_pending_consents,oauth_authorization_codes,oauth_refresh_tokens,oauth_issued_tokens,oauth_token_revocations,federation_token_revocations');
    const expiredCreatedAt=new Date('1999-12-31T23:58:00.000Z');
    const expiredAt=new Date('1999-12-31T23:59:00.000Z');
    await pool.query('INSERT INTO identity_sessions(token_hash,identity_id,created_at,expires_at) VALUES($1,$2,$3,$4)',[Buffer.alloc(32,11),owner.id,expiredCreatedAt,expiredAt]);
    await pool.query('INSERT INTO oauth_pending_consents(request_hash,identity_id,client_id,payload,expires_at) VALUES($1,$2,$3,$4::jsonb,$5)',[Buffer.alloc(32,12),owner.id,created.application.clientId,'{}',expiredAt]);
    await pool.query('INSERT INTO oauth_authorization_codes(code_hash,client_id,identity_id,redirect_uri,scopes,code_challenge,nonce,auth_time,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[Buffer.alloc(32,13),created.application.clientId,owner.id,created.application.redirectUris[0],['openid'],'A'.repeat(43),'expired-code-nonce',expiredCreatedAt,expiredAt]);
    await pool.query('INSERT INTO oauth_issued_tokens(jti,identity_id,client_id,expires_at) VALUES($1,$2,$3,$4)',['expired-issued-token',owner.id,created.application.clientId,expiredAt]);
    await pool.query('INSERT INTO oauth_refresh_tokens(token_hash,family_id,identity_id,client_id,scopes,auth_time,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)',[Buffer.alloc(32,14),'expired-refresh-family',owner.id,created.application.clientId,['openid'],expiredCreatedAt,expiredAt]);
    await pool.query('INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at) VALUES($1,$2,$3,$4)',['expired-oauth-revocation',created.application.clientId,'oidc_access',expiredAt]);
    await pool.query('INSERT INTO federation_token_revocations(jti,client_id,expires_at) VALUES($1,$2,$3)',['expired-federation-revocation',created.application.clientId,expiredAt]);
    const pruned=await new PostgresMaintenanceService(pool).pruneExpiredState({batchSize:10});
    assert.deepEqual(pruned,{identitySessions:1,pendingConsents:1,authorizationCodes:1,issuedTokens:1,refreshTokens:1,oauthRevocations:1,federationRevocations:1,accountSecurityRateLimits:0});
  } finally {
    await pool.end();
  }
});


test('account deletion scheduling and cancellation execute against the migrated PostgreSQL schema', {
  skip: !connectionString ? 'Set IDENTITY_TEST_DATABASE_URL to a dedicated disposable PostgreSQL database.' : false,
}, async () => {
  const parsed = new URL(connectionString);
  const databaseName = decodeURIComponent(parsed.pathname.slice(1));
  assert.match(databaseName, /(^|[_-])(test|testing)([_-]|$)/i,
    'Refusing to run account deletion integration tests outside a clearly named test database.');

  const pool = await createPostgresPool({ connectionString, max: 3 });
  let identity;
  try {
    await migrate(pool);
    const identities = new PostgresIdentityRepository(pool);
    const sessions = new PostgresSessionService(pool, { ttlSeconds: 600 });
    const deletion = new PostgresAccountDeletionService(pool);
    const organisations = new PostgresOrganisationRegistry(pool);
    identity = await identities.create({
      email: 'deletion-' + (await import('node:crypto')).randomBytes(12).toString('hex') + '@example.test',
      displayName: 'Deletion Integration',
      passwordHash: 'scrypt$integration-test',
    });

    const originalSession = await sessions.create(identity.id);
    const scheduled = await deletion.request(identity.id, { requestId: 'integration-delete-request' });
    assert.equal(scheduled.status, 'pending_deletion');
    assert.equal(scheduled.gracePeriodDays, 30);
    assert.ok(Date.parse(scheduled.scheduledFor) - Date.parse(scheduled.requestedAt) >= 30 * 24 * 60 * 60 * 1000);

    const stored = await pool.query(
      'SELECT status,deletion_requested_at,deletion_scheduled_for FROM identities WHERE id=$1',
      [identity.id],
    );
    assert.equal(stored.rows[0].status, 'pending_deletion');
    assert.ok(stored.rows[0].deletion_requested_at);
    assert.ok(stored.rows[0].deletion_scheduled_for);
    assert.equal(await sessions.get(originalSession.token), null);

    await assert.rejects(deletion.request(identity.id), { code: 'IDENTITY_NOT_ACTIVE' });

    const cancelled = await deletion.cancel(identity.id, { requestId: 'integration-delete-cancel' });
    assert.deepEqual(cancelled, { cancelled: true, status: 'active', requiresNewSession: true });
    assert.equal(await sessions.get(originalSession.token), null,
      'cancellation must not restore sessions revoked by the deletion request');
    const freshSession = await sessions.create(identity.id);
    assert.equal((await sessions.get(freshSession.token)).identityId, identity.id);

    const secondSchedule = await deletion.request(identity.id, { requestId: 'integration-delete-request-2' });
    assert.equal(secondSchedule.status, 'pending_deletion');
    await pool.query(
      "UPDATE identities SET deletion_requested_at=now()-interval '31 days', deletion_scheduled_for=now()-interval '1 day' WHERE id=$1",
      [identity.id],
    );

    const owner = await identities.create({
      email: 'membership-owner-' + (await import('node:crypto')).randomBytes(12).toString('hex') + '@example.test',
      displayName: 'Membership Owner',
      passwordHash: 'scrypt$integration-test',
    });
    const member = await identities.create({
      email: 'membership-member-' + (await import('node:crypto')).randomBytes(12).toString('hex') + '@example.test',
      displayName: 'Membership Member',
      passwordHash: 'scrypt$integration-test',
    });
    const organisation = await organisations.create({ name: 'Membership Disposition Test', ownerIdentityId: owner.id });
    await organisations.addMember(organisation.id, member.id, 'developer');
    await deletion.request(member.id, { requestId: 'membership-delete-request' });
    await pool.query(
      "UPDATE identities SET deletion_requested_at=now()-interval '31 days', deletion_scheduled_for=now()-interval '1 day' WHERE id=$1",
      [member.id],
    );

    const dryRun = await new PostgresAccountDeletionDryRun(pool, { codeVersion: 'postgres-integration-test' }).evaluate();
    assert.equal(dryRun.mode, 'report_only');
    assert.equal(dryRun.dueAccountCount, 2);
    assert.equal(dryRun.destructiveExecutionAvailable, false);
    const primaryAccount = dryRun.accounts.find(account => account.identityRef === identity.id);
    assert.ok(primaryAccount.blockers.includes('append_only_audit_actor_references'));
    assert.equal(primaryAccount.status, 'blocked');
    const membershipAccount = dryRun.accounts.find(account => account.identityRef === member.id);
    assert.ok(membershipAccount.blockers.includes('identity_memberships'));
    assert.ok(membershipAccount.blockers.includes('append_only_audit_actor_references'));
    assert.ok(await organisations.membership(organisation.id, member.id));
    assert.equal(await organisations.removeMember(organisation.id, member.id), true);
    assert.equal(await organisations.membership(organisation.id, member.id), null);
    const afterMembershipRemoval = await new PostgresAccountDeletionDryRun(pool, {
      codeVersion: 'postgres-integration-test',
    }).evaluate();
    const afterMembership = afterMembershipRemoval.accounts.find(account => account.identityRef === member.id);
    assert.ok(afterMembership);
    assert.ok(!afterMembership.blockers.includes('identity_memberships'));
    assert.ok(afterMembership.blockers.includes('append_only_audit_actor_references'));
    assert.equal(afterMembership.status, 'blocked');

    await assert.rejects(deletion.cancel(identity.id), { code: 'ACCOUNT_DELETION_GRACE_EXPIRED' });
    assert.equal((await pool.query('SELECT status FROM identities WHERE id=$1', [identity.id])).rows[0].status,
      'pending_deletion');
  } finally {
    await pool.end();
  }
});

test('customer metadata adapter enforces RLS and atomic single-use state on PostgreSQL', {skip:!connectionString}, async () => {
  const admin = await createPostgresPool({ connectionString });
  const role = 'dii_customer_metadata_runtime_test';
  const password = randomBytes(32).toString('hex');
  const tenantA = 'metadata-test-' + randomBytes(8).toString('hex');
  const tenantB = tenantA + '-other';
  let runtime = null, providerA = null, providerB = null;
  try {
    await admin.query('DROP OWNED BY ' + role).catch(() => {});
    await admin.query('DROP ROLE IF EXISTS ' + role);
    await admin.query(CUSTOMER_POSTGRES_METADATA_SCHEMA);
    await admin.query("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "' NOSUPERUSER NOBYPASSRLS");
    await admin.query('GRANT USAGE ON SCHEMA public TO ' + role);
    await admin.query('GRANT SELECT ON dii_customer_metadata_tenant_access TO ' + role);
    await admin.query('GRANT SELECT, INSERT, UPDATE, DELETE ON dii_customer_metadata TO ' + role);
    await admin.query("INSERT INTO dii_customer_metadata_tenant_access(db_role,tenant_id) VALUES ('" + role + "','" + tenantA + "')");
    const runtimeUrl = new URL(connectionString);
    runtimeUrl.username = role;
    runtimeUrl.password = password;
    runtime = await createPostgresPool({ connectionString: runtimeUrl.href });
    providerA = await createPostgresCustomerMetadataStore({ tenantId: tenantA, pool: runtime });
    providerB = await createPostgresCustomerMetadataStore({ tenantId: tenantB, pool: runtime });
    assert.equal(await providerA.healthCheck(), true);
    assert.equal(await providerB.healthCheck(), false);

    const created = await providerA.applications.create({
      ownerIdentityId: 'synthetic-owner', name: 'Synthetic metadata app', type: 'public',
      redirectUris: ['https://client.example.test/callback'], scopes: ['openid'],
    });
    const clientId = created.application.clientId;
    await providerA.oauthState.saveConsent('synthetic-owner', clientId, ['openid']);
    assert.equal((await providerA.applications.find(clientId)).clientId, clientId);
    assert.equal(await providerB.applications.find(clientId), null);
    const bypass = await runtime.query("SELECT record_id FROM dii_customer_metadata WHERE record_id=$1", [clientId]);
    assert.equal(bypass.rows.length, 0);

    const code = randomBytes(32), codeRecord = {
      identityId: 'synthetic-owner', clientId, redirectUri: 'https://client.example.test/callback',
      scopes: ['openid'], codeChallenge: 'synthetic-pkce-challenge', expiresAt: Math.floor(Date.now()/1000) + 300,
    };
    await providerA.oauthState.createAuthorizationCode(code, codeRecord);
    const redemptions = await Promise.all([
      providerA.oauthState.redeemAuthorizationCode(code, clientId, codeRecord.redirectUri, codeRecord.codeChallenge),
      providerA.oauthState.redeemAuthorizationCode(code, clientId, codeRecord.redirectUri, codeRecord.codeChallenge),
    ]);
    assert.equal(redemptions.filter(Boolean).length, 1);

    const pendingKey = randomBytes(32), pending = { identityId: 'synthetic-owner', clientId };
    await providerA.oauthState.createPending(pendingKey, pending, Math.floor(Date.now()/1000) + 300);
    const consumptions = await Promise.all([
      providerA.oauthState.consumePending(pendingKey, 'synthetic-owner'),
      providerA.oauthState.consumePending(pendingKey, 'synthetic-owner'),
    ]);
    assert.equal(consumptions.filter(Boolean).length, 1);

    const now = Math.floor(Date.now() / 1000);
    await providerA.oauthState.saveConsent('synthetic-owner', clientId, ['openid', 'offline_access']);
    const refreshTokenHash = randomBytes(32), familyId = 'refresh-family-' + randomBytes(8).toString('hex');
    const issuedJti = 'refresh-version-issued-' + randomBytes(8).toString('hex');
    await providerA.oauthState.createRefreshToken({
      tokenHash: refreshTokenHash, familyId, identityId: 'synthetic-owner', clientId,
      scopes: ['openid', 'offline_access'], authTime: now, expiresAt: now + 3600,
      clientVersion: 1, jti: issuedJti, accessExpiresAt: now + 600,
    });
    await providerA.oauthState.recordIssuedToken(issuedJti, 'synthetic-owner', clientId, now + 600, familyId);
    const invalidated = await providerA.oauthState.rotateRefreshToken({
      tokenHash: refreshTokenHash, newTokenHash: randomBytes(32), expiresAt: now + 3600,
      now, expectedClientId: clientId, expectedClientVersion: 2, requestedScopes: null,
    });
    assert.equal(invalidated.status, 'client_version_changed');
    assert.equal(await providerA.oauthState.isTokenRevoked(issuedJti), true,
      'a client-version change must revoke access tokens issued by the stale refresh-token family');
    const replay = await providerA.oauthState.rotateRefreshToken({
      tokenHash: refreshTokenHash, newTokenHash: randomBytes(32), expiresAt: now + 3600,
      now, expectedClientId: clientId, expectedClientVersion: 1, requestedScopes: null,
    });
    assert.equal(replay.status, 'replay');

    const revokedCodeHash = randomBytes(32);
    await providerA.oauthState.createAuthorizationCode(revokedCodeHash, {
      identityId: 'synthetic-owner', clientId, redirectUri: 'https://client.example.test/callback',
      scopes: ['openid'], codeChallenge: 'synthetic-pkce-challenge',
      expiresAt: now + 300,
    });
    await providerA.oauthState.revokeConsent('synthetic-owner', clientId);
    assert.equal(
      await providerA.oauthState.redeemAuthorizationCode(
        revokedCodeHash, clientId, 'https://client.example.test/callback', 'synthetic-pkce-challenge',
      ),
      null,
      'an authorization code must not redeem after consent revocation',
    );
    await assert.rejects(
      providerA.oauthState.createAuthorizationCode(randomBytes(32), {
        identityId: 'synthetic-owner', clientId, redirectUri: 'https://client.example.test/callback',
        scopes: ['openid'], codeChallenge: 'synthetic-pkce-challenge',
        expiresAt: now + 300,
      }),
      { code: 'INVALID_CONSENT' },
    );
    await assert.rejects(
      providerA.oauthState.recordIssuedToken('post-revoke-issued-' + randomBytes(8).toString('hex'),
        'synthetic-owner', clientId, now + 600),
      { code: 'INVALID_CONSENT' },
    );
    await assert.rejects(
      providerA.oauthState.createRefreshToken({
        tokenHash: randomBytes(32), familyId: 'post-revoke-family-' + randomBytes(8).toString('hex'),
        identityId: 'synthetic-owner', clientId, scopes: ['openid', 'offline_access'],
        authTime: now, expiresAt: now + 3600,
      }),
      { code: 'INVALID_CONSENT' },
    );

    await providerA.oauthState.saveConsent('synthetic-owner', clientId, ['openid']);
    const raceJti = 'consent-race-issued-' + randomBytes(8).toString('hex');
    const [recordResult, revokeResult] = await Promise.allSettled([
      providerA.oauthState.recordIssuedToken(raceJti, 'synthetic-owner', clientId, now + 600, null, ['openid']),
      providerA.oauthState.revokeConsent('synthetic-owner', clientId),
    ]);
    assert.equal(revokeResult.status, 'fulfilled');
    const raceRevoked = await providerA.oauthState.isTokenRevoked(raceJti);
    assert.equal(recordResult.status === 'rejected' || raceRevoked === true, true,
      'concurrent token issuance and consent revocation must never leave an active token');

    await providerA.oauthState.saveConsent('synthetic-owner', clientId, ['openid', 'offline_access']);
    const refreshRaceJti = 'consent-refresh-race-' + randomBytes(8).toString('hex');
    const [refreshResult, refreshRevokeResult] = await Promise.allSettled([
      providerA.oauthState.createRefreshToken({
        tokenHash: randomBytes(32), familyId: 'consent-refresh-family-' + randomBytes(8).toString('hex'),
        identityId: 'synthetic-owner', clientId, scopes: ['openid', 'offline_access'],
        authTime: now, expiresAt: now + 3600, jti: refreshRaceJti, accessExpiresAt: now + 600,
      }),
      providerA.oauthState.revokeConsent('synthetic-owner', clientId),
    ]);
    assert.equal(refreshRevokeResult.status, 'fulfilled');
    const refreshRaceRevoked = await providerA.oauthState.isTokenRevoked(refreshRaceJti);
    assert.equal(refreshResult.status === 'rejected' || refreshRaceRevoked === true, true,
      'concurrent refresh-token creation and consent revocation must never leave an active access token');

    await providerA.oauthState.saveConsent('synthetic-owner', clientId, ['openid', 'offline_access']);
    const rotatingHash = randomBytes(32);
    const rotatedHash = randomBytes(32);
    await providerA.oauthState.createRefreshToken({
      tokenHash: rotatingHash, familyId: 'consent-rotation-family-' + randomBytes(8).toString('hex'),
      identityId: 'synthetic-owner', clientId, scopes: ['openid', 'offline_access'],
      authTime: now, expiresAt: now + 3600,
    });
    const [rotationResult, rotationRevokeResult] = await Promise.all([
      providerA.oauthState.rotateRefreshToken({
        tokenHash: rotatingHash, newTokenHash: rotatedHash, expiresAt: now + 3600,
        now, expectedClientId: clientId, expectedClientVersion: 1, requestedScopes: null,
      }),
      providerA.oauthState.revokeConsent('synthetic-owner', clientId),
    ]);
    assert.equal(rotationRevokeResult, true);
    if (rotationResult.status === 'rotated') {
      const afterRevokeRotation = await providerA.oauthState.rotateRefreshToken({
        tokenHash: rotatedHash, newTokenHash: randomBytes(32), expiresAt: now + 3600,
        now, expectedClientId: clientId, expectedClientVersion: 1, requestedScopes: null,
      });
      assert.notEqual(afterRevokeRotation.status, 'rotated',
        'a rotated refresh-token family must not remain usable after concurrent consent revocation');
    } else {
      assert.equal(rotationResult.status, 'consent_revoked');
    }

  } finally {
    if (providerA) await providerA.close().catch(() => {});
    else if (runtime) await runtime.end().catch(() => {});
    await admin.query("DELETE FROM dii_customer_metadata WHERE tenant_id LIKE 'metadata-test-%'").catch(() => {});
    await admin.query('DELETE FROM dii_customer_metadata_tenant_access WHERE db_role=$1', [role]).catch(() => {});
    await admin.query('DROP OWNED BY ' + role).catch(() => {});
    await admin.query('DROP ROLE IF EXISTS ' + role).catch(() => {});
    await admin.end();
  }
});
