const LIFECYCLE_STATUSES = new Set(['active', 'suspended', 'deleted']);

function requiredText(value, name, max = 256) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max ||
      value.trim() !== value || /[\\u0000-\\u001f\\u007f]/.test(value)) {
    throw new TypeError(name + ' is invalid.');
  }
}

function validateEvent(event, tenantId) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    throw new TypeError('DII lifecycle event is invalid.');
  }
  requiredText(event.eventId, 'eventId');
  requiredText(event.tenantId, 'tenantId', 128);
  requiredText(event.principalRef, 'principalRef');
  requiredText(event.subjectRef, 'subjectRef');
  requiredText(event.clientId, 'clientId');
  requiredText(event.leaseToken, 'leaseToken', 512);
  if (event.tenantId !== tenantId || !LIFECYCLE_STATUSES.has(event.status) ||
      !Number.isSafeInteger(event.statusVersion) || event.statusVersion < 1) {
    throw new TypeError('DII lifecycle event scope or version is invalid.');
  }
  return Object.freeze({
    contractVersion: '0.1',
    eventId: event.eventId,
    tenantId: event.tenantId,
    principalRef: event.principalRef,
    subjectRef: event.subjectRef,
    clientId: event.clientId,
    status: event.status,
    statusVersion: event.statusVersion,
  });
}

/**
 * Delivers DII-owned identity lifecycle transitions to MAS, which remains the
 * owner of authentication sessions and token revocation.
 *
 * The State Authority outbox is the only retry/lease authority. The MAS port
 * must make applyIdentityLifecycleEvent idempotent by eventId and acknowledge
 * the exact event/version only after its session/token revocation is durable.
 * This dispatcher creates no local queue, timer, cache or persistence.
 */
export function createDiiMasLifecycleOutboxDispatcher({
  stateAuthority,
  masLifecycleProvider,
  workerId,
  leaseSeconds,
  batchLimit,
} = {}) {
  if (!stateAuthority ||
      typeof stateAuthority.claimLifecycleOutbox !== 'function' ||
      typeof stateAuthority.completeLifecycleOutbox !== 'function' ||
      typeof stateAuthority.healthCheck !== 'function') {
    throw new TypeError('The durable DII State Authority lifecycle outbox is required.');
  }
  if (!masLifecycleProvider ||
      typeof masLifecycleProvider.applyIdentityLifecycleEvent !== 'function' ||
      typeof masLifecycleProvider.healthCheck !== 'function') {
    throw Object.assign(new TypeError('An authenticated MAS lifecycle delivery provider is required.'), {
      code: 'DII_MAS_LIFECYCLE_PROVIDER_REQUIRED',
    });
  }
  requiredText(workerId, 'workerId', 128);
  if (!Number.isSafeInteger(leaseSeconds) || leaseSeconds < 10 || leaseSeconds > 300 ||
      !Number.isSafeInteger(batchLimit) || batchLimit < 1 || batchLimit > 25) {
    throw new TypeError('DII lifecycle outbox lease and batch bounds are invalid.');
  }

  async function healthCheck(tenantId) {
    requiredText(tenantId, 'tenantId', 128);
    try {
      const [authority, mas] = await Promise.all([
        stateAuthority.healthCheck(tenantId),
        masLifecycleProvider.healthCheck(),
      ]);
      return authority?.status === 'ready' && mas === true;
    } catch {
      return false;
    }
  }

  async function dispatchOnce({ tenantId } = {}) {
    requiredText(tenantId, 'tenantId', 128);
    const claim = await stateAuthority.claimLifecycleOutbox({
      tenantId, workerId, limit: batchLimit, leaseSeconds,
    });
    if (!claim || !Array.isArray(claim.events) || claim.events.length > batchLimit) {
      throw new Error('DII lifecycle outbox claim response is invalid.');
    }

    let delivered = 0;
    let deferred = 0;
    for (const claimed of claim.events) {
      const event = validateEvent(claimed, tenantId);
      try {
        const acknowledgement = await masLifecycleProvider.applyIdentityLifecycleEvent(event);
        if (!acknowledgement || acknowledgement.accepted !== true ||
            acknowledgement.eventId !== event.eventId ||
            acknowledgement.statusVersion !== event.statusVersion) {
          throw new Error('MAS lifecycle acknowledgement did not match the delivered event.');
        }
        const completed = await stateAuthority.completeLifecycleOutbox({
          tenantId,
          eventId: event.eventId,
          workerId,
          leaseToken: claimed.leaseToken,
          outcome: 'delivered',
        });
        if (completed?.completed !== true) {
          throw new Error('DII lifecycle outbox acknowledgement was not committed.');
        }
        delivered++;
      } catch {
        // Do not acknowledge failed/ambiguous delivery. The State Authority
        // lease expires and a later worker retries the same eventId.
        deferred++;
      }
    }
    return Object.freeze({
      claimed: claim.events.length,
      delivered,
      deferred,
      status: deferred > 0 ? 'delivery_pending' : 'complete',
    });
  }

  return Object.freeze({ healthCheck, dispatchOnce });
}

export default createDiiMasLifecycleOutboxDispatcher;
