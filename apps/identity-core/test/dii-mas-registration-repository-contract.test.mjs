import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { runDiiMasRegistrationRepositoryContract } from '../src/dii-mas-registration-repository-contract.mjs';

function createSharedMapTestDouble() {
  const records = new Map();
  let next = 0;
  return {
    createRepository() {
      return {
        async registerOrRecover(input) {
          const scope = [input.tenantId, input.clientId, input.registrationRequestRef].join('\\0');
          const fingerprint = createHash('sha256').update(JSON.stringify({
            principalType: input.principalType,
            identity: input.identity,
          })).digest('hex');
          const existing = records.get(scope);
          if (existing) {
            if (existing.fingerprint !== fingerprint) {
              return {
                tenantId: input.tenantId,
                clientId: input.clientId,
                registrationRequestRef: input.registrationRequestRef,
                status: 'conflict',
              };
            }
            return {
              tenantId: input.tenantId,
              clientId: input.clientId,
              registrationRequestRef: input.registrationRequestRef,
              status: 'already_processed',
              principalRef: existing.principalRef,
              subjectRef: existing.subjectRef,
            };
          }
          const record = {
            fingerprint,
            principalRef: 'test-principal-' + (++next),
            subjectRef: 'test-subject-' + next,
          };
          records.set(scope, record);
          return {
            tenantId: input.tenantId,
            clientId: input.clientId,
            registrationRequestRef: input.registrationRequestRef,
            status: 'created',
            principalRef: record.principalRef,
            subjectRef: record.subjectRef,
          };
        },
      };
    },
  };
}

test('reusable DII repository suite checks tenant/client isolation, cross-instance concurrency and restart recovery', async () => {
  const store = createSharedMapTestDouble();
  const result = await runDiiMasRegistrationRepositoryContract({
    namespace: 'dii-contract-test-20261218',
    createRepository: async () => store.createRepository(),
  });
  assert.equal(result.status, 'adapter-contract-passed');
  assert.equal(result.productionQualified, false);
  assert.deepEqual(result.scenarios, [
    'atomic-create',
    'idempotent-retry',
    'changed-payload-conflict',
    'client-scope-isolation',
    'tenant-scope-isolation',
    'concurrent-single-subject',
    'cross-instance-concurrent-single-subject',
    'restart-recovery',
  ]);
  assert.equal(result.contractVersion, '1.1.0');
});

test('repository suite fails closed when no adapter factory is supplied', async () => {
  await assert.rejects(
    runDiiMasRegistrationRepositoryContract(),
    /createRepository factory is required/,
  );
});
