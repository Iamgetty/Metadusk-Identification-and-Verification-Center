import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasLifecycleOutboxDispatcher } from '../src/dii-mas-lifecycle-outbox-dispatcher.mjs';

const tenantId = 'tenant-dii-lifecycle-test';
const event = Object.freeze({
  eventId: 'evt_dii_lifecycle_0001',
  tenantId,
  principalRef: 'dii_prn_abcdefghijklmnop',
  subjectRef: 'dii_sub_abcdefghijklmnop',
  clientId: 'mas-client-test',
  status: 'suspended',
  statusVersion: 2,
  leaseToken: 'lease-token-test',
});

function harness({ events = [event], deliver, complete } = {}) {
  const calls = [];
  const stateAuthority = {
    async healthCheck(receivedTenant) {
      calls.push(['health', receivedTenant]);
      return { status: 'ready' };
    },
    async claimLifecycleOutbox(input) {
      calls.push(['claim', input]);
      return { events };
    },
    async completeLifecycleOutbox(input) {
      calls.push(['complete', input]);
      return complete ? complete(input) : { completed: true };
    },
  };
  const masLifecycleProvider = {
    async healthCheck() { calls.push(['mas-health']); return true; },
    async applyIdentityLifecycleEvent(input) {
      calls.push(['deliver', input]);
      return deliver ? deliver(input) : {
        accepted: true, eventId: input.eventId, statusVersion: input.statusVersion,
      };
    },
  };
  const dispatcher = createDiiMasLifecycleOutboxDispatcher({
    stateAuthority, masLifecycleProvider,
    workerId: 'mas-revocation-consumer-v1',
    leaseSeconds: 60,
    batchLimit: 10,
  });
  return { dispatcher, calls };
}

test('delivers an exact tenant-bound lifecycle event and acknowledges only after MAS accepts it', async () => {
  const { dispatcher, calls } = harness();
  const result = await dispatcher.dispatchOnce({ tenantId });
  assert.deepEqual(result, { claimed: 1, delivered: 1, deferred: 0, status: 'complete' });
  const deliveryIndex = calls.findIndex(call => call[0] === 'deliver');
  const acknowledgementIndex = calls.findIndex(call => call[0] === 'complete');
  assert.ok(deliveryIndex >= 0 && acknowledgementIndex > deliveryIndex);
  assert.deepEqual(calls[deliveryIndex][1], {
    contractVersion: '0.1',
    eventId: event.eventId,
    tenantId,
    principalRef: event.principalRef,
    subjectRef: event.subjectRef,
    clientId: event.clientId,
    status: event.status,
    statusVersion: event.statusVersion,
  });
  assert.deepEqual(calls[acknowledgementIndex][1], {
    tenantId, eventId: event.eventId,
    workerId: 'mas-revocation-consumer-v1',
    leaseToken: event.leaseToken,
    outcome: 'delivered',
  });
});

test('does not acknowledge when MAS delivery fails so the durable lease can expire and retry', async () => {
  const { dispatcher, calls } = harness({
    deliver: async () => { throw new Error('private transport details'); },
  });
  const result = await dispatcher.dispatchOnce({ tenantId });
  assert.deepEqual(result, { claimed: 1, delivered: 0, deferred: 1, status: 'delivery_pending' });
  assert.equal(calls.some(call => call[0] === 'complete'), false);
});

test('does not acknowledge an MAS response for a different event or status version', async () => {
  const { dispatcher, calls } = harness({
    deliver: async input => ({
      accepted: true, eventId: input.eventId, statusVersion: input.statusVersion + 1,
    }),
  });
  const result = await dispatcher.dispatchOnce({ tenantId });
  assert.equal(result.deferred, 1);
  assert.equal(calls.some(call => call[0] === 'complete'), false);
});

test('retains the event for retry when State Authority acknowledgement is ambiguous', async () => {
  const { dispatcher } = harness({
    complete: async () => ({ completed: false }),
  });
  const result = await dispatcher.dispatchOnce({ tenantId });
  assert.deepEqual(result, { claimed: 1, delivered: 0, deferred: 1, status: 'delivery_pending' });
});

test('rejects cross-tenant, malformed and unsupported lifecycle events before delivery', async () => {
  for (const invalid of [
    { ...event, tenantId: 'other-tenant' },
    { ...event, status: 'unknown' },
    { ...event, statusVersion: 0 },
    { ...event, subjectRef: '' },
  ]) {
    const { dispatcher, calls } = harness({ events: [invalid] });
    await assert.rejects(() => dispatcher.dispatchOnce({ tenantId }));
    assert.equal(calls.some(call => call[0] === 'deliver'), false);
    assert.equal(calls.some(call => call[0] === 'complete'), false);
  }
});

test('health requires both the durable State Authority and MAS lifecycle provider', async () => {
  const { dispatcher, calls } = harness();
  assert.equal(await dispatcher.healthCheck(tenantId), true);
  assert.deepEqual(calls.slice(0, 2), [['health', tenantId], ['mas-health']]);
});
