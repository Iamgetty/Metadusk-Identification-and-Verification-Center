import test from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { createDiiMasStateAuthorityRepository } from '../src/dii-mas-state-authority-repository.mjs';

// The Worker module imports Cloudflare's DurableObject base class. The adapter
// test runs the real Worker and real DO operation code against an in-memory
// SQLite implementation of the Durable Object storage API; only Cloudflare's
// host-provided base class and remote signer/witness services are stubbed.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:workers') {
      return {
        url: 'data:text/javascript,export class DurableObject {}',
        shortCircuit: true,
      };
    }
    return nextResolve(specifier, context);
  },
});

const { default: stateAuthorityWorker, DiiTenantState } =
  await import('../cloudflare/dii-state-authority-worker.mjs');

function createSqlStorage(database) {
  return {
    exec(statement, ...parameters) {
      const prepared = database.prepare(statement);
      if (prepared.columns().length > 0) {
        const rows = prepared.all(...parameters);
        return {
          toArray: () => rows,
          one: () => rows[0],
        };
      }
      prepared.run(...parameters);
      return {
        toArray: () => [],
        one: () => undefined,
      };
    },
  };
}

function createDurableObjectBinding(env) {
  const instances = new Map();
  const databases = [];
  const binding = {
    idFromName(name) {
      return name;
    },
    get(id) {
      if (!instances.has(id)) {
        const database = new DatabaseSync(':memory:');
        databases.push(database);
        const storage = {
          sql: createSqlStorage(database),
          transactionSync(callback) {
            database.exec('BEGIN IMMEDIATE');
            try {
              const result = callback();
              database.exec('COMMIT');
              return result;
            } catch (error) {
              database.exec('ROLLBACK');
              throw error;
            }
          },
        };
        const context = {
          storage,
          blockConcurrencyWhile(callback) {
            return callback();
          },
        };
        instances.set(id, new DiiTenantState(context, env));
      }
      return instances.get(id);
    },
    close() {
      for (const database of databases) database.close();
    },
  };
  return binding;
}

test('Node repository adapter executes the real DII State Authority Worker and Durable Object operations', async () => {
  const witnessState = new Map();
  const originalFetch = globalThis.fetch;
  const testOnlyServiceToken = 'state-authority-test-token-' + 'x'.repeat(32);
  const testOnlySignerSecret = 'test-signer-shared-secret-' + 's'.repeat(32);
  const testOnlyWitnessToken = 'test-witness-service-token-' + 'w'.repeat(32);

  const signer = {
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path.endsWith('/health')) {
        return Response.json({ status: 'ready', activeKid: 'test-audit-key-v1' });
      }
      if (path.endsWith('/sign')) {
        const input = await request.json();
        return Response.json({
          kid: input.kid,
          // Shape-only fixture: this test exercises Worker plumbing and audit
          // state transitions, not the production signer's cryptographic proof.
          signature: 'A'.repeat(86),
        });
      }
      return new Response(null, { status: 404 });
    },
  };

  globalThis.fetch = async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const path = new URL(request.url).pathname;
    const operation = path.split('/').at(-1);
    const body = await request.json();
    if (operation === 'health') {
      return Response.json({ ok: true, result: {
        status: 'ready', tenantId: body.tenantId, atomicCompareAndSet: true,
        tenantIsolation: true, durable: true, immutableArchive: true,
        encryptedArchive: true, pointInTimeRecovery: true, encryptedTable: true,
        archiveConsistent: true,
      } });
    }
    if (operation === 'read') {
      return Response.json({ ok: true, result: witnessState.get(body.tenantId) ?? null });
    }
    if (operation === 'advance') {
      const current = witnessState.get(body.tenantId) ?? null;
      const currentSize = current?.treeSize ?? 0;
      const currentRoot = current?.rootHash ?? null;
      if (body.expectedTreeSize !== currentSize || body.expectedRootHash !== currentRoot) {
        return Response.json({ ok: false, error: 'witness_precondition_failed' }, { status: 409 });
      }
      witnessState.set(body.tenantId, body.checkpoint);
      return Response.json({
        ok: true,
        result: {
          advanced: true,
          treeSize: body.checkpoint.treeSize,
          rootHash: body.checkpoint.rootHash,
        },
      });
    }
    return Response.json({ ok: false, error: 'not_found' }, { status: 404 });
  };

  let binding;
  try {
    const env = {
      DII_STATE_AUTHORITY_TOKEN: testOnlyServiceToken,
      DII_SIGNER_SHARED_SECRET: testOnlySignerSecret,
      DII_SIGNER: signer,
      DII_AUDIT_WITNESS_URL: 'https://audit-witness.test/',
      DII_AUDIT_WITNESS_TOKEN: testOnlyWitnessToken,
    };
    binding = createDurableObjectBinding(env);
    env.TENANT_STATE = binding;

    const repository = createDiiMasStateAuthorityRepository({
      endpoint: 'https://state-authority.test',
      serviceToken: testOnlyServiceToken,
      fetchImpl: (url, options) => {
        const incoming = new Request(url, options);
        const incomingUrl = new URL(incoming.url);
        const prefix = '/internal/dii-state-authority';
        if (!incomingUrl.pathname.startsWith(prefix + '/')) {
          return new Response(null, { status: 404 });
        }
        const authorityUrl = new URL(
          incomingUrl.pathname.slice(prefix.length) + incomingUrl.search,
          'https://state-authority.test',
        );
        return stateAuthorityWorker.fetch(new Request(authorityUrl, incoming), env);
      },
    });

    const unauthorized = await stateAuthorityWorker.fetch(new Request(
      'https://state-authority.test/v1/dii/portable-identity/healthCheck',
      {
        method: 'POST',
        headers: { authorization: 'Bearer wrong-token', 'content-type': 'application/json' },
        body: JSON.stringify({ tenantId: 'dii.mas.service' }),
      },
    ), env);
    assert.equal(unauthorized.status, 401);

    const unsupportedMediaType = await stateAuthorityWorker.fetch(new Request(
      'https://state-authority.test/v1/dii/portable-identity/healthCheck',
      {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + testOnlyServiceToken,
          'content-type': 'text/plain',
        },
        body: JSON.stringify({ tenantId: 'dii.mas.service' }),
      },
    ), env);
    assert.equal(unsupportedMediaType.status, 415);
    assert.deepEqual(await unsupportedMediaType.json(), {
      ok: false, error: 'UNSUPPORTED_MEDIA_TYPE',
    });

    const oversizedChunk = new Uint8Array(524289).fill(0x41);
    let oversizedStreamCancelled = false;
    const oversizedRequest = new Request(
      'https://state-authority.test/v1/dii/portable-identity/healthCheck',
      {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + testOnlyServiceToken,
          'content-type': 'application/json',
        },
        body: new ReadableStream({
          start(controller) { controller.enqueue(oversizedChunk); },
          cancel() { oversizedStreamCancelled = true; },
        }),
        duplex: 'half',
      },
    );
    const oversizedResponse = await stateAuthorityWorker.fetch(oversizedRequest, env);
    assert.equal(oversizedResponse.status, 413);
    assert.deepEqual(await oversizedResponse.json(), { ok: false, error: 'BODY_TOO_LARGE' });
    assert.equal(oversizedChunk.every(byte => byte === 0), true,
      'the chunk that crosses the request limit must be zeroized');
    assert.equal(oversizedStreamCancelled, true,
      'the request stream must be cancelled after the size limit is exceeded');

    const request = {
      tenantId: 'tenant-mas-e2e',
      clientId: 'mas-client-e2e',
      registrationRequestRef: 'registration-e2e-001',
      principalType: 'person',
      identity: {
        email: 'person@example.com',
        displayName: 'Person Example',
      },
    };

    const created = await repository.registerOrRecover(request);
    assert.equal(created.status, 'created');
    assert.match(created.principalRef, /^dii_prn_[A-Za-z0-9_-]+$/);
    assert.match(created.subjectRef, /^dii_sub_[A-Za-z0-9_-]+$/);

    const resolved = await repository.resolvePrincipalReference({
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
    });
    assert.deepEqual(resolved, {
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
      status: 'active', subjectRef: created.subjectRef,
    });
    const crossTenant = await repository.resolvePrincipalReference({
      tenantId: 'another-tenant', principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
    });
    assert.deepEqual(crossTenant, {
      tenantId: 'another-tenant', principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
      status: 'not_found',
    });
    const unsupportedOrganisation = await repository.resolvePrincipalReference({
      tenantId: request.tenantId, principalType: 'organisation',
      principalRef: created.principalRef, clientId: request.clientId,
    });
    assert.equal(unsupportedOrganisation.status, 'not_found');

    const recovered = await repository.registerOrRecover(request);
    assert.equal(recovered.status, 'created');
    assert.equal(recovered.principalRef, created.principalRef);
    assert.equal(recovered.subjectRef, created.subjectRef);

    const conflict = await repository.registerOrRecover({
      ...request,
      identity: { ...request.identity, displayName: 'Changed Person' },
    });
    assert.equal(conflict.status, 'conflict');
    assert.equal(Object.hasOwn(conflict, 'principalRef'), false);
    assert.equal(Object.hasOwn(conflict, 'subjectRef'), false);

    const nonceCommand = {
      scope: 'dii.mas.registration',
      keyId: 'mas-signing-key-v1',
      nonce: 'nonce-e2e-abcdefghijklmnopqrstuvwx123456',
      correlationId: 'correlation-e2e-001',
      expiresAt: Math.floor(Date.now() / 1000) + 120,
    };
    assert.equal(await repository.consumeServiceNonce(nonceCommand), true);
    assert.equal(witnessState.get('dii.mas.service')?.treeSize, 1,
      'first-use nonce audit must be advanced to the existing witness');
    assert.equal(await repository.consumeServiceNonce(nonceCommand), false);
    assert.equal(witnessState.get('dii.mas.service')?.treeSize, 1,
      'replayed nonce must not append another audit event');

    const subjectResolutionNonce = {
      ...nonceCommand,
      scope: 'dii.mas.subject-resolution',
      nonce: 'nonce-subject-resolution-abcdefghijklmnop',
      correlationId: 'correlation-subject-resolution-001',
    };
    assert.equal(await repository.consumeServiceNonce(subjectResolutionNonce), true);
    assert.equal(witnessState.get('dii.mas.service')?.treeSize, 2,
      'subject-resolution nonce must use the same durable replay and audit authority');
    assert.equal(await repository.consumeServiceNonce(subjectResolutionNonce), false);
    assert.equal(witnessState.get('dii.mas.service')?.treeSize, 2,
      'subject-resolution replay must not append a second audit event');

    const diiTenant = 'tenant-dii-state-e2e';
    const diiIdentityId = 'identity-dii-e2e-0001';
    async function callDiiState(operation, input) {
      const response = await stateAuthorityWorker.fetch(new Request(
        'https://state-authority.test/v1/dii/identity-state/' + operation,
        {
          method: 'POST',
          headers: {
            authorization: 'Bearer ' + testOnlyServiceToken,
            'content-type': 'application/json',
          },
          body: JSON.stringify(input),
        },
      ), env);
      const envelope = await response.json();
      if (!response.ok) throw new Error('DII state operation ' + operation + ' failed: ' + response.status + ' ' + JSON.stringify(envelope));
      assert.equal(envelope.ok, true);
      return envelope.result;
    }

    const masDiiAudit = await callDiiState('readDiiAuditHistory', {
      tenantId: request.tenantId, limit: 20,
    });
    assert.ok(masDiiAudit.events.some(event => event.eventType === 'dii.identity.created'),
      'MAS registration must create a DII-owned identity audit receipt');

    const registeredDiiIdentity = await callDiiState('getDiiIdentity', {
      tenantId: request.tenantId, identityId: created.principalRef,
    });
    assert.equal(registeredDiiIdentity.status, 'active');
    assert.equal(registeredDiiIdentity.identityId, created.principalRef);
    assert.equal(registeredDiiIdentity.subjectRef, created.subjectRef);
    assert.equal(registeredDiiIdentity.profile.primaryEmail, request.identity.email);

    const masPrincipalSuspended = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: request.tenantId, identityId: created.principalRef, expectedStatusVersion: 1,
      status: 'suspended', reasonCode: 'risk.review',
      idempotencyKey: 'a'.repeat(32),
    });
    assert.equal(masPrincipalSuspended.statusVersion, 2);
    const suspendedResolution = await repository.resolvePrincipalReference({
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
    });
    assert.equal(suspendedResolution.status, 'disabled');
    assert.equal(Object.hasOwn(suspendedResolution, 'subjectRef'), false);
    const suspendedEvent = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: request.tenantId, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(suspendedEvent.events.length, 1);
    assert.equal(suspendedEvent.events[0].subjectRef, created.subjectRef);
    assert.equal(suspendedEvent.events[0].principalRef, created.principalRef);
    assert.equal(suspendedEvent.events[0].clientId, request.clientId);
    assert.equal(suspendedEvent.events[0].tenantId, request.tenantId);
    assert.equal((await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: request.tenantId, eventId: suspendedEvent.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: suspendedEvent.events[0].leaseToken,
      outcome: 'delivered',
    })).completed, true);

    const masPrincipalReactivated = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: request.tenantId, identityId: created.principalRef, expectedStatusVersion: 2,
      status: 'active', reasonCode: 'review.cleared',
      idempotencyKey: 'b'.repeat(32),
    });
    assert.equal(masPrincipalReactivated.statusVersion, 3);
    const activeResolution = await repository.resolvePrincipalReference({
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
    });
    assert.deepEqual(activeResolution, {
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
      status: 'active', subjectRef: created.subjectRef,
    });
    const reactivatedEvent = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: request.tenantId, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(reactivatedEvent.events.length, 1);
    assert.equal(reactivatedEvent.events[0].status, 'active');
    assert.equal((await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: request.tenantId, eventId: reactivatedEvent.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: reactivatedEvent.events[0].leaseToken,
      outcome: 'delivered',
    })).completed, true);

    const masDeleted = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: request.tenantId, identityId: created.principalRef, expectedStatusVersion: 3,
      status: 'deleted', reasonCode: 'privacy.request',
      idempotencyKey: 'c'.repeat(32),
    });
    assert.equal(masDeleted.statusVersion, 4);
    const masDeletionEvent = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: request.tenantId, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(masDeletionEvent.events.length, 1);
    assert.equal((await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: request.tenantId, eventId: masDeletionEvent.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: masDeletionEvent.events[0].leaseToken,
      outcome: 'delivered',
    })).completed, true);
    assert.equal((await callDiiState('deleteDiiIdentity', {
      tenantId: request.tenantId, identityId: created.principalRef, expectedStatusVersion: 4,
      idempotencyKey: 'd'.repeat(32),
    })).deleted, true);
    assert.deepEqual(await repository.resolvePrincipalReference({
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
    }), {
      tenantId: request.tenantId, principalType: 'person',
      principalRef: created.principalRef, clientId: request.clientId,
      status: 'not_found',
    });
    const replayAfterDeletion = await repository.registerOrRecover(request);
    assert.equal(replayAfterDeletion.status, 'conflict',
      'privacy deletion must leave a non-PII tombstone that prevents registration replay');
    assert.deepEqual(await callDiiState('getDiiIdentity', {
      tenantId: request.tenantId, identityId: created.principalRef,
    }), { status: 'not_found' });

    const diiStateHealth = await callDiiState('healthCheckDiiIdentityState', { tenantId: diiTenant });
    assert.equal(diiStateHealth.status, 'degraded');
    assert.ok(diiStateHealth.blockers.includes('dii-identity-state-runtime-conformance-pending'));
    assert.ok(!diiStateHealth.blockers.includes('independent-security-assessment-pending'),
      'independent assessment remains a post-launch obligation, not a runtime blocker');
    assert.ok(!diiStateHealth.blockers.includes('full-portable-authority-conformance-pending'),
      'portable credential conformance must not be conflated with first-party DII identity-state conformance');

    const diiCreateInput = {
      tenantId: diiTenant,
      identityId: diiIdentityId,
      idempotencyKey: 'dii-create-idempotency-0001',
      profile: { displayName: 'DII Example', primaryEmail: 'dii@example.com', locale: 'en' },
    };
    const diiCreated = await callDiiState('createOrRecoverDiiIdentity', diiCreateInput);
    assert.equal(diiCreated.status, 'created');
    assert.equal(diiCreated.statusVersion, 1);
    assert.match(diiCreated.subjectRef, /^dii_sub_[A-Za-z0-9_-]+$/);
    const diiRetry = await callDiiState('createOrRecoverDiiIdentity', diiCreateInput);
    assert.deepEqual(diiRetry, diiCreated, 'idempotent registration must return the original stable references');

    const diiConflict = await callDiiState('createOrRecoverDiiIdentity', {
      ...diiCreateInput,
      idempotencyKey: 'dii-create-idempotency-0002',
      profile: { displayName: 'Changed DII Example' },
    });
    assert.deepEqual(diiConflict, { status: 'conflict', identityId: diiIdentityId });

    const diiRead = await callDiiState('getDiiIdentity', { tenantId: diiTenant, identityId: diiIdentityId });
    assert.equal(diiRead.status, 'active');
    assert.equal(diiRead.profile.displayName, 'DII Example');
    const diiCrossTenant = await callDiiState('getDiiIdentity', {
      tenantId: 'tenant-dii-other', identityId: diiIdentityId,
    });
    assert.deepEqual(diiCrossTenant, { status: 'not_found' });

    await assert.rejects(async () => {
      await callDiiState('createOrRecoverDiiIdentity', {
        ...diiCreateInput,
        identityId: 'identity-dii-e2e-0002',
        idempotencyKey: 'dii-create-idempotency-0003',
        profile: { displayName: 'No credentials', password_hash: 'must-not-persist' },
      });
    }, /failed: 503/);

    const proofingDecidedAt = Math.floor(Date.now() / 1000);
    const proofing = await callDiiState('bindDiiProofingDecision', {
      tenantId: diiTenant,
      identityId: diiIdentityId,
      expectedStatusVersion: 1,
      expectedProofingVersion: 0,
      decisionId: 'proofing-decision-dii-0001',
      evidenceRef: 'evidence-reference-dii-0001',
      evidenceDigest: 'a'.repeat(64),
      decision: 'approved',
      issuer: 'metadusk-proofing-v1',
      assuranceLevel: 'substantial',
      decidedAt: proofingDecidedAt,
      idempotencyKey: 'dii-proofing-idempotency-0001',
    });
    assert.equal(proofing.bound, true);
    assert.equal(proofing.proofingVersion, 1);
    const proofingRetry = await callDiiState('bindDiiProofingDecision', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 1,
      expectedProofingVersion: 0, decisionId: 'proofing-decision-dii-0001',
      evidenceRef: 'evidence-reference-dii-0001', evidenceDigest: 'a'.repeat(64),
      decision: 'approved', issuer: 'metadusk-proofing-v1',
      assuranceLevel: 'substantial', decidedAt: proofingDecidedAt,
      idempotencyKey: 'dii-proofing-idempotency-0001',
    });
    assert.equal(proofingRetry.proofingVersion, 1);

    // Distinct decisions racing against the same proofing version must not
    // overwrite one another. The State Authority's optimistic version check
    // is the serialization boundary for concurrent proofing operators.
    const competingProofing = await Promise.allSettled([
      callDiiState('bindDiiProofingDecision', {
        tenantId: diiTenant, identityId: diiIdentityId,
        expectedStatusVersion: 1, expectedProofingVersion: 1,
        decisionId: 'proofing-decision-dii-race-a',
        evidenceRef: 'evidence-reference-dii-race-a', evidenceDigest: 'c'.repeat(64),
        decision: 'approved', issuer: 'metadusk-proofing-v1',
        assuranceLevel: 'substantial', decidedAt: proofingDecidedAt + 1,
        idempotencyKey: 'dii-proofing-race-idempotency-a',
      }),
      callDiiState('bindDiiProofingDecision', {
        tenantId: diiTenant, identityId: diiIdentityId,
        expectedStatusVersion: 1, expectedProofingVersion: 1,
        decisionId: 'proofing-decision-dii-race-b',
        evidenceRef: 'evidence-reference-dii-race-b', evidenceDigest: 'd'.repeat(64),
        decision: 'rejected', issuer: 'metadusk-proofing-v1',
        assuranceLevel: 'substantial', decidedAt: proofingDecidedAt + 1,
        idempotencyKey: 'dii-proofing-race-idempotency-b',
      }),
    ]);
    assert.equal(competingProofing.filter(result => result.status === 'fulfilled').length, 1,
      'only one concurrent decision may advance a proofing version');
    assert.equal(competingProofing.filter(result => result.status === 'rejected').length, 1,
      'the stale concurrent decision must fail closed');
    const proofingAfterRace = await callDiiState('getDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId,
    });
    assert.equal(proofingAfterRace.proofingVersion, 2);
    assert.equal(proofingAfterRace.proofingDecision.proofingVersion, 2);

    await assert.rejects(() => callDiiState('bindDiiProofingDecision', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 1,
      expectedProofingVersion: 0, decisionId: 'proofing-decision-dii-altered',
      evidenceRef: 'evidence-reference-dii-0001', evidenceDigest: 'a'.repeat(64),
      decision: 'approved', issuer: 'metadusk-proofing-v1',
      assuranceLevel: 'substantial', decidedAt: Math.floor(Date.now() / 1000),
      idempotencyKey: 'dii-proofing-idempotency-0001',
    }), /failed: 503/);


    await assert.rejects(() => callDiiState('bindDiiProofingDecision', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 1,
      expectedProofingVersion: 0, decisionId: 'proofing-decision-dii-0002',
      evidenceRef: 'evidence-reference-dii-0002', evidenceDigest: 'b'.repeat(64),
      decision: 'review', issuer: 'metadusk-proofing-v1', assuranceLevel: 'substantial',
      decidedAt: Math.floor(Date.now() / 1000),
      idempotencyKey: 'dii-proofing-idempotency-0002',
    }), /failed: 503/);

    const appendedReceipt = await callDiiState('appendDiiAuditReceipt', {
      tenantId: diiTenant, eventType: 'dii.identity.manual-review',
      subjectRef: diiCreated.subjectRef,
      metadata: { requestId: 'review-request-0001', reasonCode: 'operator.review', stateVersion: 1 },
      idempotencyKey: 'dii-audit-idempotency-0001',
    });
    assert.ok(appendedReceipt.receiptId);

    const suspended = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 1,
      status: 'suspended', reasonCode: 'risk.review',
      idempotencyKey: 'dii-status-idempotency-0001',
    });
    assert.equal(suspended.status, 'suspended');
    assert.equal(suspended.statusVersion, 2);

    // A suspended identity cannot accept a later proofing decision, even when
    // the caller supplies the current lifecycle and proofing versions.
    await assert.rejects(() => callDiiState('bindDiiProofingDecision', {
      tenantId: diiTenant, identityId: diiIdentityId,
      expectedStatusVersion: 2, expectedProofingVersion: 2,
      decisionId: 'proofing-decision-dii-suspended',
      evidenceRef: 'evidence-reference-dii-suspended', evidenceDigest: 'e'.repeat(64),
      decision: 'approved', issuer: 'metadusk-proofing-v1',
      assuranceLevel: 'substantial', decidedAt: proofingDecidedAt + 2,
      idempotencyKey: 'dii-proofing-suspended-idempotency-0001',
    }), /failed: 503/);
    const suspendedProofingState = await callDiiState('getDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId,
    });
    assert.equal(suspendedProofingState.status, 'suspended');
    assert.equal(suspendedProofingState.proofingVersion, 2,
      'rejected proofing on a suspended identity must not advance its proofing version');

    const claimed = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(claimed.events.length, 1);
    assert.equal(claimed.events[0].status, 'suspended');
    const acknowledged = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: claimed.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: claimed.events[0].leaseToken,
      outcome: 'delivered',
    });
    assert.equal(acknowledged.completed, true);
    const afterAcknowledgement = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(afterAcknowledgement.events.length, 0,
      'delivered outbox rows must release their subject references');

    const reactivated = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 2,
      status: 'active', reasonCode: 'review.cleared',
      idempotencyKey: 'dii-status-idempotency-0002',
    });
    assert.equal(reactivated.statusVersion, 3);
    const activationEvent = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(activationEvent.events.length, 1);
    assert.equal(activationEvent.events[0].status, 'active');
    const activationAcknowledged = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: activationEvent.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: activationEvent.events[0].leaseToken,
      outcome: 'delivered',
    });
    assert.equal(activationAcknowledged.completed, true);
    const exported = await callDiiState('exportDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId,
      idempotencyKey: 'dii-export-idempotency-0001',
    });
    assert.equal(exported.format, 'dii-identity-export-v1');
    assert.equal(exported.identity.profile.displayName, 'DII Example');
    assert.equal(exported.identity.proofingDecision.decision, 'approved');

    const history = await callDiiState('readDiiAuditHistory', {
      tenantId: diiTenant, limit: 50,
    });
    assert.ok(history.events.some(event => event.eventType === 'dii.identity.created'));
    assert.ok(history.events.some(event => event.eventType === 'dii.identity.proofing-bound'));
    assert.ok(history.events.some(event => event.eventType === 'dii.identity.status-changed'));
    const verified = await callDiiState('verifyDiiAuditHistory', {
      tenantId: diiTenant, receiptId: diiCreated.auditReceipt.receiptId,
    });
    assert.ok(verified.inclusionProof);
    assert.equal(verified.checkpoint.tenantId, diiTenant);

    const deletedStatus = await callDiiState('transitionDiiIdentityStatus', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 3,
      status: 'deleted', reasonCode: 'privacy.request',
      idempotencyKey: 'dii-status-idempotency-0003',
    });
    assert.equal(deletedStatus.statusVersion, 4);
    await assert.rejects(() => callDiiState('deleteDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 4,
      idempotencyKey: 'dii-delete-idempotency-0001',
    }), /failed: 503/, 'final privacy deletion must wait for downstream revocation');
    const deletionEvent = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 10, leaseSeconds: 60,
    });
    assert.equal(deletionEvent.events.length, 1);
    assert.equal(deletionEvent.events[0].status, 'deleted');
    const deletionAcknowledged = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: deletionEvent.events[0].eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: deletionEvent.events[0].leaseToken,
      outcome: 'delivered',
    });
    assert.equal(deletionAcknowledged.completed, true);
    const privacyDeleted = await callDiiState('deleteDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId, expectedStatusVersion: 4,
      idempotencyKey: 'dii-delete-idempotency-0001',
    });
    assert.equal(privacyDeleted.deleted, true);
    assert.deepEqual(await callDiiState('getDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId,
    }), { status: 'not_found' });
    await assert.rejects(() => callDiiState('exportDiiIdentity', {
      tenantId: diiTenant, identityId: diiIdentityId,
      idempotencyKey: 'dii-export-idempotency-0001',
    }), /failed: 503/, 'privacy deletion must purge cached export packages');
    await assert.rejects(() => callDiiState('verifyDiiAuditHistory', {
      tenantId: diiTenant, receiptId: 'non-dii-audit-receipt-00000001',
    }), /failed: 503/, 'DII audit verification must not expose portable-credential receipts');

    // A leased oldest event must not consume the next claim's page and
    // starve a different pending identity lifecycle event.
    const outboxIdentityIds = ['identity-dii-outbox-0001','identity-dii-outbox-0002'];
    for (let index = 0; index < outboxIdentityIds.length; index += 1) {
      const identityId = outboxIdentityIds[index];
      await callDiiState('createOrRecoverDiiIdentity', {
        tenantId: diiTenant, identityId,
        idempotencyKey: 'dii-outbox-create-' + String(index + 1).padStart(4, '0'),
        profile: { displayName: 'Outbox Queue ' + (index + 1) },
      });
      await callDiiState('transitionDiiIdentityStatus', {
        tenantId: diiTenant, identityId, expectedStatusVersion: 1,
        status: 'suspended', reasonCode: 'risk.review',
        idempotencyKey: 'dii-outbox-suspend-' + String(index + 1).padStart(4, '0'),
      });
    }
    const firstOutboxClaim = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 1, leaseSeconds: 60,
    });
    assert.equal(firstOutboxClaim.events.length, 1);
    const secondOutboxClaim = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 1, leaseSeconds: 60,
    });
    assert.equal(secondOutboxClaim.events.length, 1,
      'a currently leased first event must not starve the next pending event');
    assert.notEqual(secondOutboxClaim.events[0].eventId, firstOutboxClaim.events[0].eventId);
    for (const claimedEvent of [...firstOutboxClaim.events, ...secondOutboxClaim.events]) {
      const completed = await callDiiState('completeDiiLifecycleOutbox', {
        tenantId: diiTenant, eventId: claimedEvent.eventId,
        workerId: 'mas-revocation-consumer-v1', leaseToken: claimedEvent.leaseToken,
        outcome: 'delivered',
      });
      assert.equal(completed.completed, true);
    }

    // A failed delivery must be delayed rather than immediately reclaimed.
    const retryIdentityId = 'identity-dii-outbox-retry-0001';
    await callDiiState('createOrRecoverDiiIdentity', {
      tenantId: diiTenant, identityId: retryIdentityId,
      idempotencyKey: 'dii-outbox-retry-create-0001',
      profile: { displayName: 'Outbox Retry' },
    });
    await callDiiState('transitionDiiIdentityStatus', {
      tenantId: diiTenant, identityId: retryIdentityId, expectedStatusVersion: 1,
      status: 'suspended', reasonCode: 'risk.review',
      idempotencyKey: 'dii-outbox-retry-suspend-0001',
    });
    const retryClaim = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 1, leaseSeconds: 60,
    });
    assert.equal(retryClaim.events.length, 1);
    const retryEvent = retryClaim.events[0];
    const wrongWorkerCompletion = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: retryEvent.eventId,
      workerId: 'unexpected-revocation-consumer-v1', leaseToken: retryEvent.leaseToken,
      outcome: 'delivered',
    });
    assert.equal(wrongWorkerCompletion.completed, false,
      'a worker that does not own the lease must not acknowledge the event');
    const wrongTokenCompletion = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: retryEvent.eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: 'x'.repeat(32),
      outcome: 'delivered',
    });
    assert.equal(wrongTokenCompletion.completed, false,
      'a stale or incorrect lease token must not acknowledge the event');
    const retried = await callDiiState('completeDiiLifecycleOutbox', {
      tenantId: diiTenant, eventId: retryEvent.eventId,
      workerId: 'mas-revocation-consumer-v1', leaseToken: retryEvent.leaseToken,
      outcome: 'retry',
    });
    assert.equal(retried.completed, true);
    const immediateRetryClaim = await callDiiState('claimDiiLifecycleOutbox', {
      tenantId: diiTenant, workerId: 'mas-revocation-consumer-v1', limit: 1, leaseSeconds: 60,
    });
    assert.equal(immediateRetryClaim.events.length, 0,
      'a failed delivery must wait for its bounded retry backoff');

    const health = await repository.healthCheck();
    assert.equal(health.status, 'degraded');
    assert.equal(health.guarantees.signerRuntime, true);
    assert.equal(health.guarantees.independentWitness, true);
    assert.equal(health.guarantees.archiveConsistent, true);
    assert.ok(!health.blockers.includes('signer-and-witness-runtime-not-configured-or-qualified'));
    assert.ok(health.blockers.includes('backup-and-restore-not-qualified'));
  } finally {
    globalThis.fetch = originalFetch;
    binding?.close();
  }
});
