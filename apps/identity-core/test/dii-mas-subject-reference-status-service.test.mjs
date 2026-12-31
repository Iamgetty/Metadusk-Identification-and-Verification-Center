import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiMasSubjectReferenceStatusService } from '../src/dii-mas-subject-reference-status-service.mjs';

const request = {
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  subjectRef: 'dii-subject-reference-00000001',
  clientId: 'mas-client-a',
};
function trusted(calls = []) {
  return {
    async assertOperationAllowed(operation, scope) {
      calls.push({ operation, scope });
    },
  };
}

test('subject-reference status authorizes the exact tenant, client and immutable subject reference', async () => {
  const calls = [];
  const service = new DiiMasSubjectReferenceStatusService({
    subjectReferenceRegistry: {
      async resolve(input) {
        calls.push(input);
        return { status: 'active', tenantId: 'tenant-a', subjectRef: request.subjectRef, principalType: 'person' };
      },
      async healthCheck() { return true; },
    },
  });
  const result = await service.resolveSubjectReference({ trustedCaller: trusted(calls), request });
  assert.deepEqual(result, {
    contractVersion: '0.1', tenantId: 'tenant-a', clientId: request.clientId, status: 'active', subjectRef: request.subjectRef,
  });
  assert.equal(calls[0].operation, 'dii.identity.resolve_subject_reference');
  assert.deepEqual(calls[0].scope, {
    tenantId: request.tenantId, subjectRef: request.subjectRef, clientId: request.clientId,
  });
  assert.deepEqual(calls[1], { tenantId: request.tenantId, subjectRef: request.subjectRef });
});

test('inactive, missing and ambiguous subjects return privacy-safe signed outcomes', async () => {
  for (const status of ['disabled', 'not_found', 'ambiguous']) {
    const service = new DiiMasSubjectReferenceStatusService({
      subjectReferenceRegistry: {
        async resolve() { return { status }; },
        async healthCheck() { return true; },
      },
    });
    const result = await service.resolveSubjectReference({ trustedCaller: trusted(), request });
    assert.deepEqual(result, { contractVersion: '0.1', tenantId: request.tenantId, clientId: request.clientId, status });
    assert.equal(Object.hasOwn(result, 'subjectRef'), false);
  }
});

test('subject-reference status rejects cross-tenant, substituted and inactive-reference disclosure', async () => {
  for (const result of [
    { status: 'active', tenantId: 'tenant-b', subjectRef: request.subjectRef },
    { status: 'active', tenantId: 'tenant-a', subjectRef: 'different-subject' },
    { status: 'disabled', subjectRef: request.subjectRef },
  ]) {
    const service = new DiiMasSubjectReferenceStatusService({
      subjectReferenceRegistry: {
        async resolve() { return result; },
        async healthCheck() { return true; },
      },
    });
    await assert.rejects(service.resolveSubjectReference({ trustedCaller: trusted(), request }));
  }
});

test('subject-reference status requires a trusted caller and exact credential-free request', async () => {
  const service = new DiiMasSubjectReferenceStatusService({
    subjectReferenceRegistry: {
      async resolve() { throw new Error('must not run'); },
      async healthCheck() { return true; },
    },
  });
  await assert.rejects(service.resolveSubjectReference({ request }), /Authenticated MAS service caller/);
  await assert.rejects(service.resolveSubjectReference({
    trustedCaller: trusted(), request: { ...request, accessToken: 'secret' },
  }), /invalid shape/);
  await assert.rejects(service.resolveSubjectReference({
    trustedCaller: trusted(), request: { ...request, contractVersion: '0.2' },
  }), /unsupported/);
});
