import { randomUUID } from 'node:crypto';

const STATUSES = new Set(['created', 'already_processed', 'conflict', 'rejected']);
const RESULT_KEYS = new Set([
  'tenantId', 'clientId', 'registrationRequestRef', 'status',
  'principalRef', 'subjectRef',
]);

function assert(condition, message) {
  if (!condition) throw new Error('DII registration repository contract: ' + message);
}

function exactKeys(value, allowed, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), label + ' must be an object');
  assert(Object.keys(value).every(key => allowed.has(key)), label + ' contains an unsupported field');
}

function assertResult(result, input, allowedStatuses, label) {
  exactKeys(result, RESULT_KEYS, label);
  assert(result.tenantId === input.tenantId, label + ' tenant scope mismatch');
  assert(result.clientId === input.clientId, label + ' client scope mismatch');
  assert(result.registrationRequestRef === input.registrationRequestRef, label + ' request scope mismatch');
  assert(STATUSES.has(result.status), label + ' status is invalid');
  assert(allowedStatuses.includes(result.status), label + ' status is unexpected');
  if (result.status === 'created' || result.status === 'already_processed') {
    assert(typeof result.principalRef === 'string' && result.principalRef.length > 0, label + ' principalRef missing');
    assert(typeof result.subjectRef === 'string' && result.subjectRef.length > 0, label + ' subjectRef missing');
  } else {
    assert(result.principalRef === undefined && result.subjectRef === undefined, label + ' leaks identity references on terminal result');
  }
  return result;
}

function request(scope, identity) {
  return Object.freeze({
    tenantId: scope.tenantId,
    clientId: scope.clientId,
    registrationRequestRef: scope.registrationRequestRef,
    principalType: 'person',
    identity: Object.freeze(identity),
  });
}

/**
 * Reusable contract suite for a real DII registration repository adapter.
 *
 * createRepository({ namespace }) must return a fresh adapter instance over
 * the same durable backing store when called repeatedly with the same
 * namespace. The suite uses synthetic records only. Run it only against an
 * isolated test environment; it creates records and intentionally does not
 * delete them because deletion would conceal durability/recovery defects.
 *
 * Passing this suite is adapter-contract evidence, not proof of free-tier
 * eligibility, backup/restore, tenant-wide isolation, or production approval.
 */
export async function runDiiMasRegistrationRepositoryContract({
  createRepository,
  namespace = 'dii-registration-contract-' + randomUUID(),
} = {}) {
  assert(typeof createRepository === 'function', 'createRepository factory is required');
  assert(typeof namespace === 'string' && /^[a-zA-Z0-9._:-]{8,128}$/.test(namespace), 'isolated test namespace is invalid');

  const scope = Object.freeze({
    tenantId: namespace + '-tenant',
    clientId: namespace + '-client',
    registrationRequestRef: namespace + '-request',
  });
  const firstIdentity = Object.freeze({
    email: namespace + '@example.invalid',
    displayName: 'DII Contract Subject',
  });
  const changedIdentity = Object.freeze({
    email: namespace + '-changed@example.invalid',
    displayName: 'Changed DII Contract Subject',
  });
  const input = request(scope, firstIdentity);

  const firstRepository = await createRepository({ namespace });
  assert(firstRepository && typeof firstRepository.registerOrRecover === 'function', 'repository must implement registerOrRecover');
  const created = assertResult(
    await firstRepository.registerOrRecover(input), input, ['created'], 'initial registration',
  );

  const retry = assertResult(
    await firstRepository.registerOrRecover(input), input, ['already_processed'], 'idempotent retry',
  );
  assert(retry.principalRef === created.principalRef && retry.subjectRef === created.subjectRef,
    'idempotent retry must recover the same principal and subject');

  const changed = assertResult(
    await firstRepository.registerOrRecover(request(scope, changedIdentity)),
    request(scope, changedIdentity), ['conflict', 'rejected'], 'changed-payload retry',
  );
  assert(changed.status === 'conflict' || changed.status === 'rejected',
    'same idempotency scope with changed identity must not create a second subject');

  const isolatedScope = Object.freeze({
    ...scope,
    clientId: scope.clientId + '-other',
  });
  const isolatedInput = request(isolatedScope, firstIdentity);
  const isolated = assertResult(
    await firstRepository.registerOrRecover(isolatedInput),
    isolatedInput,
    ['created'],
    'client scope isolation',
  );
  assert(isolated.subjectRef !== created.subjectRef,
    'different client scope must not alias the original subject');

  const isolatedTenantScope = Object.freeze({
    ...scope,
    tenantId: scope.tenantId + '-other',
  });
  const isolatedTenantInput = request(isolatedTenantScope, firstIdentity);
  const isolatedTenant = assertResult(
    await firstRepository.registerOrRecover(isolatedTenantInput),
    isolatedTenantInput,
    ['created'],
    'tenant scope isolation',
  );
  assert(isolatedTenant.subjectRef !== created.subjectRef,
    'different tenant scope must not alias the original subject');

  const concurrentScope = Object.freeze({
    ...scope,
    registrationRequestRef: scope.registrationRequestRef + '-concurrent',
  });
  const concurrentInput = request(concurrentScope, firstIdentity);
  const concurrentResults = await Promise.all(
    Array.from({ length: 8 }, () => firstRepository.registerOrRecover(concurrentInput)),
  );
  const checkedConcurrent = concurrentResults.map((result, index) =>
    assertResult(
      result,
      concurrentInput,
      ['created', 'already_processed'],
      'concurrent registration ' + index,
    ),
  );
  const concurrentRefs = new Set(checkedConcurrent.map(result => result.subjectRef));
  assert(concurrentRefs.size === 1, 'concurrent same-scope requests must resolve to one subject');
  assert(checkedConcurrent.filter(result => result.status === 'created').length === 1,
    'exactly one concurrent request must report created');

  const crossInstanceScope = Object.freeze({
    ...scope,
    registrationRequestRef: scope.registrationRequestRef + '-cross-instance',
  });
  const crossInstanceInput = request(crossInstanceScope, firstIdentity);
  const independentRepositories = await Promise.all(
    Array.from({ length: 8 }, () => createRepository({ namespace })),
  );
  assert(independentRepositories.every(repository =>
    repository && typeof repository.registerOrRecover === 'function' && repository !== firstRepository),
  'cross-instance concurrency requires fresh repository adapters');
  const crossInstanceResults = await Promise.all(
    independentRepositories.map(repository => repository.registerOrRecover(crossInstanceInput)),
  );
  const checkedCrossInstance = crossInstanceResults.map((result, index) =>
    assertResult(
      result,
      crossInstanceInput,
      ['created', 'already_processed'],
      'cross-instance concurrent registration ' + index,
    ),
  );
  const crossInstanceRefs = new Set(checkedCrossInstance.map(result => result.subjectRef));
  assert(crossInstanceRefs.size === 1,
    'independent repository instances must resolve concurrent requests to one subject');
  assert(checkedCrossInstance.filter(result => result.status === 'created').length === 1,
    'exactly one independent repository instance must report created');

  const restartedRepository = await createRepository({ namespace });
  assert(restartedRepository && restartedRepository !== firstRepository,
    'factory must return a fresh repository instance for restart-recovery verification');
  const recovered = assertResult(
    await restartedRepository.registerOrRecover(input),
    input,
    ['already_processed'],
    'restart recovery',
  );
  assert(recovered.principalRef === created.principalRef && recovered.subjectRef === created.subjectRef,
    'restart recovery must return the original durable identity references');

  return Object.freeze({
    contractVersion: '1.1.0',
    namespace,
    status: 'adapter-contract-passed',
    scenarios: Object.freeze([
      'atomic-create',
      'idempotent-retry',
      'changed-payload-conflict',
      'client-scope-isolation',
      'tenant-scope-isolation',
      'concurrent-single-subject',
      'cross-instance-concurrent-single-subject',
      'restart-recovery',
    ]),
    productionQualified: false,
  });
}
