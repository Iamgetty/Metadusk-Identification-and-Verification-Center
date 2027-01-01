const LIFECYCLE_STATUSES = new Set(['active', 'suspended', 'deleted']);
const MAS_ACK_OUTCOMES = new Set(['applied', 'duplicate', 'stale']);
const OPAQUE_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$/;
const REASON_CODE = /^[a-z][a-z0-9._:-]{0,95}$/;

function requiredText(value, name, max = 256) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max ||
      value.trim() !== value || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new TypeError(name + ' is invalid.');
  }
}

function validateEvent(event, tenantId) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    throw new TypeError('DII lifecycle event is invalid.');
  }
  requiredText(event.eventId, 'eventId');
  requiredText(event.tenantId, 'tenantId', 128);
  requiredText(event.identityId, 'identityId');
  requiredText(event.principalRef, 'principalRef');
  requiredText(event.subjectRef, 'subjectRef');
  requiredText(event.clientId, 'clientId', 128);
  requiredText(event.reasonCode, 'reasonCode', 96);
  requiredText(event.leaseToken, 'leaseToken', 512);
  if (!OPAQUE_REFERENCE.test(event.eventId) ||
      !OPAQUE_REFERENCE.test(event.identityId) ||
      !OPAQUE_REFERENCE.test(event.principalRef) ||
      !OPAQUE_REFERENCE.test(event.subjectRef) ||
      event.identityId !== event.principalRef ||
      event.principalType !== 'person' ||
      event.eventType !== 'identity.status.changed' ||
      !REASON_CODE.test(event.reasonCode) ||
      !Number.isSafeInteger(event.createdAt) || event.createdAt < 1 ||
      event.tenantId !== tenantId || !LIFECYCLE_STATUSES.has(event.status) ||
      !Number.isSafeInteger(event.statusVersion) || event.statusVersion < 1) {
    throw new TypeError('DII lifecycle event scope, shape or version is invalid.');
  }
  return Object.freeze({
    eventId: event.eventId,
    tenantId: event.tenantId,
    identityId: event.identityId,
    principalRef: event.principalRef,
    clientId: event.clientId,
    principalType: event.principalType,
    subjectRef: event.subjectRef,
    eventType: event.eventType,
    status: event.status,
    statusVersion: event.statusVersion,
    reasonCode: event.reasonCode,
    createdAt: event.createdAt,
  });
}

/**
 * Delivers DII-owned identity lifecycle transitions to MAS, which remains the
 * owner of authentication sessions and token revocation.
 *
 * The event shape and acknowledgement match MAS's durable
 * createDiiLifecycleRevocationConsumer contract. The State Authority outbox
 * remains the only retry/lease authority; no local queue or persistence exists.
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
        if (!acknowledgement || acknowledgement.acknowledged !== true ||
            acknowledgement.eventId !== event.eventId ||
            !MAS_ACK_OUTCOMES.has(acknowledgement.outcome)) {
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
