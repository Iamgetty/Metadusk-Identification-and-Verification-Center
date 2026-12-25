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
