import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiMasSubjectResolutionService } from '../src/dii-mas-subject-resolution-service.mjs';

const request = Object.freeze({
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  principalType: 'person',
  principalRef: 'principal-ref-1',
  clientId: 'client-a',
});
const caller = Object.freeze({
  async assertOperationAllowed(operation, scope) {
    assert.equal(operation, 'dii.identity.resolve');
    assert.deepEqual(scope, {
      tenantId: request.tenantId,
      principalType: request.principalType,
      principalRef: request.principalRef,
      clientId: request.clientId,
    });
  },
});
const active = Object.freeze({
  tenantId: 'tenant-a',
  principalType: 'person',
  principalRef: 'principal-ref-1',
  clientId: 'client-a',
  status: 'active',
  subjectRef: 'subject-ref-1',
});

function serviceFor(result) {
  return new DiiMasSubjectResolutionService({
    subjectRepository: {
      async resolvePrincipalReference(input) {
        assert.deepEqual(input, {
          tenantId: request.tenantId,
          principalType: request.principalType,
          principalRef: request.principalRef,
          clientId: request.clientId,
        });
        return result;
      },
    },
  });
}

test('resolves an active DII principal to its immutable subject reference', async () => {
  const service = serviceFor(active);
  assert.deepEqual(await service.resolveSubject({ trustedCaller: caller, request }), {
    contractVersion: '0.1',
    tenantId: 'tenant-a',
    status: 'active',
    subjectRef: 'subject-ref-1',
  });
});

test('returns privacy-safe inactive, missing and ambiguous outcomes', async () => {
  for (const status of ['disabled', 'not_found', 'ambiguous']) {
    const service = serviceFor({
      tenantId: 'tenant-a',
      principalType: 'person',
      principalRef: 'principal-ref-1',
      clientId: 'client-a',
      status,
    });
    assert.deepEqual(await service.resolveSubject({ trustedCaller: caller, request }), {
      contractVersion: '0.1',
      tenantId: 'tenant-a',
      status,
    });
  }
});

test('rejects a non-active result that attempts to disclose a subject reference', async () => {
  const service = serviceFor({ ...active, status: 'disabled' });
  await assert.rejects(service.resolveSubject({ trustedCaller: caller, request }), /must not disclose/);
});

test('rejects cross-tenant, cross-client, principal substitution and unknown repository fields', async () => {
  for (const result of [
    { ...active, tenantId: 'tenant-b' },
    { ...active, clientId: 'client-b' },
    { ...active, principalRef: 'principal-ref-2' },
    { ...active, unexpected: true },
  ]) {
    const service = serviceFor(result);
    await assert.rejects(service.resolveSubject({ trustedCaller: caller, request }));
  }
});

test('rejects malformed requests and unauthenticated callers before repository access', async () => {
  let calls = 0;
  const service = new DiiMasSubjectResolutionService({
    subjectRepository: { async resolvePrincipalReference() { calls += 1; return active; } },
  });
  await assert.rejects(service.resolveSubject({ request }), /Authenticated MAS service caller/);
  await assert.rejects(service.resolveSubject({
    trustedCaller: caller,
    request: { ...request, password: 'must-not-be-accepted' },
  }), /invalid shape/);
  assert.equal(calls, 0);
});

test('fails closed when the selected DII identity authority is unavailable', async () => {
  const service = new DiiMasSubjectResolutionService({
    subjectRepository: { async resolvePrincipalReference() { throw new Error('offline'); } },
  });
  await assert.rejects(
    service.resolveSubject({ trustedCaller: caller, request }),
    error => error.code === 'DII_SUBJECT_RESOLUTION_UNAVAILABLE',
  );
});
