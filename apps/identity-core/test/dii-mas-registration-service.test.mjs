import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiMasRegistrationService } from '../src/dii-mas-registration-service.mjs';

const request = {
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  clientId: 'client-a',
  principalType: 'person',
  registrationRequestRef: 'req-001',
  identity: {
    email: '  Alice@Example.COM  ',
    displayName: '  Alice Example  ',
  },
};
const trustedCaller = {
  async assertOperationAllowed(operation, scope) {
    assert.equal(operation, 'dii.identity.register');
    assert.deepEqual(scope,{tenantId:'tenant-a',clientId:'client-a',principalType:'person'});
  },
};

test('DII normalizes identity before validating the credential-free v0.1 message and repository write', async () => {
  let received;
  const service = new DiiMasRegistrationService({
    registrationRepository: {
      async registerOrRecover(input) {
        received = input;
        return {
          tenantId: input.tenantId,
          clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef,
          status: 'created',
          principalRef: 'principal-001',
          subjectRef: 'subject-001',
        };
      },
    },
  });
  const response = await service.registerIdentity({ trustedCaller, request });
  assert.deepEqual(received.identity, {
    email: 'alice@example.com',
    displayName: 'Alice Example',
  });
  assert.equal(response.status, 'created');
  assert.equal(response.subjectRef, 'subject-001');
  assert.equal(Object.hasOwn(received, 'password'), false);
});

test('DII returns privacy-safe conflict without principal or subject references', async () => {
  const service = new DiiMasRegistrationService({
    registrationRepository: {
      async registerOrRecover(input) {
        return {
          tenantId: input.tenantId,
          clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef,
          status: 'conflict',
        };
      },
    },
  });
  const response = await service.registerIdentity({ trustedCaller, request });
  assert.equal(response.status, 'conflict');
  assert.equal(Object.hasOwn(response, 'principalRef'), false);
  assert.equal(Object.hasOwn(response, 'subjectRef'), false);
});

test('DII requires an authenticated caller and operation authorization before repository access', async () => {
  let calls = 0;
  const service = new DiiMasRegistrationService({
    registrationRepository: { async registerOrRecover() { calls += 1; } },
  });
  await assert.rejects(service.registerIdentity({ request }), error => error.code === 'DII_SERVICE_AUTH_REQUIRED');
  await assert.rejects(service.registerIdentity({
    request,
    trustedCaller: { async assertOperationAllowed() { throw new Error('denied'); } },
  }), /denied/);
  assert.equal(calls, 0);
});

test('DII rejects credential fields and malformed identity values before repository access', async () => {
  let calls = 0;
  const service = new DiiMasRegistrationService({
    registrationRepository: { async registerOrRecover() { calls += 1; } },
  });
  await assert.rejects(service.registerIdentity({
    trustedCaller,
    request: { ...request, password: 'must-not-cross-boundary' },
  }));
  await assert.rejects(service.registerIdentity({
    trustedCaller,
    request: { ...request, identity: { ...request.identity, password: 'must-not-cross-boundary' } },
  }));
  await assert.rejects(service.registerIdentity({
    trustedCaller,
    request: { ...request, identity: { email: 'bad\u0000@example.com', displayName: 'Alice' } },
  }));
  assert.equal(calls, 0);
});

test('DII fails closed on repository outage and rejects mismatched repository scope', async () => {
  const unavailable = new DiiMasRegistrationService({
    registrationRepository: { async registerOrRecover() { throw new Error('sensitive internal detail'); } },
  });
  await assert.rejects(
    unavailable.registerIdentity({ trustedCaller, request }),
    error => error.code === 'DII_REGISTRATION_UNAVAILABLE' && !error.message.includes('sensitive'),
  );

  const mismatched = new DiiMasRegistrationService({
    registrationRepository: {
      async registerOrRecover(input) {
        return {
          tenantId: 'another-tenant',
          clientId: input.clientId,
          registrationRequestRef: input.registrationRequestRef,
          status: 'created',
          principalRef: 'principal-001',
          subjectRef: 'subject-001',
        };
      },
    },
  });
  await assert.rejects(mismatched.registerIdentity({ trustedCaller, request }), /scope mismatch/);
});

test('DII consumes registration and subject-resolution nonces through the same durable replay authority', async () => {
  const consumed = [];
  const service = new DiiMasRegistrationService({
    registrationRepository: {
      async registerOrRecover() {},
      async consumeServiceNonce(command) { consumed.push(command); return true; },
    },
  });
  for (const scope of ['dii.mas.registration', 'dii.mas.subject-resolution', 'dii.mas.subject-reference-status']) {
    assert.equal(await service.consumeServiceNonce({
      scope, keyId: 'mas-key-v1', nonce: 'nonce-value-1234567890123456',
      expiresAt: 1890000000, correlationId: 'correlation-value-123456789012',
    }), true);
  }
  assert.deepEqual(consumed.map(command => command.scope), [
    'dii.mas.registration', 'dii.mas.subject-resolution', 'dii.mas.subject-reference-status',
  ]);
  await assert.rejects(service.consumeServiceNonce({
    scope: 'dii.mas.unapproved', keyId: 'mas-key-v1',
    nonce: 'nonce-value-1234567890123456', expiresAt: 1890000000,
    correlationId: 'correlation-value-123456789012',
  }), /invalid/);
});
