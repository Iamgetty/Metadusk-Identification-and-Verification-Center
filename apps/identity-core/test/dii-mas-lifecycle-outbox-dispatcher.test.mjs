import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasLifecycleOutboxDispatcher } from '../src/dii-mas-lifecycle-outbox-dispatcher.mjs';

const tenantId = 'tenant-dii-lifecycle-test';
const event = Object.freeze({
  eventId: 'dii_evt_0123456789abcdef01234567',
  tenantId,
  identityId: 'dii_prn_abcdefghijklmnop',
  principalRef: 'dii_prn_abcdefghijklmnop',
  subjectRef: 'dii_sub_abcdefghijklmnop',
  clientId: 'mas-client-test',
  principalType: 'person',
  eventType: 'identity.status.changed',
  status: 'suspended',
  statusVersion: 2,
  reasonCode: 'risk.review',
  createdAt: 1_800_000_000,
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
        acknowledged: true, eventId: input.eventId, outcome: 'applied', revokedSessions: 2, revokedRefreshTokenFamilies: 1,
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
    eventId: event.eventId,
    tenantId,
    identityId: event.identityId,
    principalRef: event.principalRef,
    clientId: event.clientId,
    principalType: 'person',
    subjectRef: event.subjectRef,
    eventType: 'identity.status.changed',
    status: 'suspended',
    statusVersion: 2,
    reasonCode: 'risk.review',
    createdAt: 1_800_000_000,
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

test('accepts MAS applied, duplicate and stale outcomes as durable acknowledgements', async () => {
  for (const outcome of ['applied', 'duplicate', 'stale']) {
    const { dispatcher, calls } = harness({
      deliver: async input => ({ acknowledged: true, eventId: input.eventId, outcome }),
    });
    const result = await dispatcher.dispatchOnce({ tenantId });
    assert.equal(result.delivered, 1);
    assert.equal(calls.some(call => call[0] === 'complete'), true);
  }
});

test('does not acknowledge a MAS response for another event or unsupported outcome', async () => {
  for (const acknowledgement of [
    { acknowledged: true, eventId: 'dii_evt_999999999999999999999999', outcome: 'applied' },
    { acknowledged: true, eventId: event.eventId, outcome: 'pending' },
    { acknowledged: false, eventId: event.eventId, outcome: 'applied' },
  ]) {
    const { dispatcher, calls } = harness({ deliver: async () => acknowledgement });
    const result = await dispatcher.dispatchOnce({ tenantId });
    assert.equal(result.deferred, 1);
    assert.equal(calls.some(call => call[0] === 'complete'), false);
  }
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
    { ...event, identityId: 'dii_prn_zyxwvutsrqponmlk' },
    { ...event, principalType: 'service' },
    { ...event, eventType: 'identity.created' },
    { ...event, reasonCode: 'INVALID REASON' },
    { ...event, createdAt: 0 },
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
