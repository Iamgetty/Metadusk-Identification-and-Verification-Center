import { randomUUID } from 'node:crypto';
import {
  createCustomerIdentityServices,
  customerIdentityId,
} from './customer-identity-provider.mjs';

const RESERVED_TENANT = /^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/;
const SUBJECT = /^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/;

/**
 * Positive customer-owned registration and lifecycle conformance.
 *
 * The isolated harness performs customer-side identity creation, status
 * transitions, synthetic session issuance and deletion. DII is exercised only
 * through its existing delegated adapter and receives opaque session tokens
 * and approved identity claims; no password/verifier is passed to DII.
 */
export async function runDelegatedRegistrationLifecycleConformance({
  provider,
  harness,
  tenantId,
}) {
  const runId = randomUUID();
  const checks = [];
  let subject;
  let identityId;
  let cleanupPassed = false;
  let context;

  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));
  const report = () => Object.freeze({
    runId,
    passed: cleanupPassed && checks.length === 12 && checks.every(check => check.passed),
    checks: Object.freeze([...checks]),
  });

  if (!RESERVED_TENANT.test(tenantId ?? '') || !provider || !harness ||
      typeof harness.createSyntheticIdentity !== 'function' ||
      typeof harness.setSyntheticIdentityStatus !== 'function' ||
      typeof harness.deleteSyntheticIdentity !== 'function' ||
      typeof harness.createSyntheticSession !== 'function') {
    for (const id of [
      'positive-registration-create-readback',
      'registration-authentication',
      'registration-cross-tenant-denial',
      'lifecycle-suspend-authoritative-readback',
      'lifecycle-suspend-session-rejection',
      'lifecycle-restore-authoritative-readback',
      'lifecycle-restore-fresh-session',
      'lifecycle-close-authoritative-readback',
      'lifecycle-close-auth-rejection',
      'lifecycle-closed-reactivation-rejected',
      'dii-lifecycle-mutation-rejected',
      'synthetic-identity-cleanup',
    ]) record(id, false);
    return report();
  }

  context = Object.freeze({ tenantId, runId });
  try {
    const created = await harness.createSyntheticIdentity({
      runId,
      tenantId,
      email: `dii-${runId}@conformance.example.test`,
      displayName: 'DII Synthetic Lifecycle',
    }, context);
    const candidateSubject = created?.subject;
    if (typeof candidateSubject !== 'string' || !SUBJECT.test(candidateSubject)) {
      throw new Error('Invalid synthetic subject.');
    }
    subject = candidateSubject;
    identityId = customerIdentityId(tenantId, subject);
    const stored = await provider.getIdentity(subject, context);
    const createdOk = Boolean(stored) && stored.subject === subject &&
      stored.status === 'active' && stored.email === `dii-${runId}@conformance.example.test`;
    record('positive-registration-create-readback', createdOk);
    if (!createdOk) throw new Error('Synthetic identity read-back mismatch.');

    const services = createCustomerIdentityServices({ provider, tenantId });
    const initialSession = await harness.createSyntheticSession(subject, context);
    const authenticated = await services.authenticationService.authenticate(initialSession?.sessionToken, {
      purpose: 'dii-delegated-registration-lifecycle-conformance',
    });
    const authOk = Boolean(authenticated) && authenticated.identity.id === identityId &&
      authenticated.identity.status === 'active';
    record('registration-authentication', authOk);
    if (!authOk) throw new Error('Newly registered identity did not authenticate.');
    const foreignTenantContext = Object.freeze({ tenantId: 'mdi-conformance-isolation-' + runId });
    const crossTenantIdentity = await provider.getIdentity(subject, foreignTenantContext);
    const crossTenantDenied = crossTenantIdentity === null;
    record('registration-cross-tenant-denial', crossTenantDenied);
    if (!crossTenantDenied) throw new Error('Newly registered identity was visible in another tenant.');
    const initialToken = initialSession.sessionToken;

    await harness.setSyntheticIdentityStatus(subject, 'suspended', context);
    const suspendedIdentity = await provider.getIdentity(subject, context);
    const suspendedReadback = suspendedIdentity?.status === 'suspended';
    record('lifecycle-suspend-authoritative-readback', suspendedReadback);
    if (!suspendedReadback) throw new Error('Suspension was not reflected by the customer authority.');
    const suspended = await services.authenticationService.authenticate(initialToken, {
      purpose: 'dii-delegated-registration-lifecycle-conformance',
    });
    const suspendedOk = suspended === null;
    record('lifecycle-suspend-session-rejection', suspendedOk);
    if (!suspendedOk) throw new Error('Suspended identity retained an authenticated session.');

    await harness.setSyntheticIdentityStatus(subject, 'active', context);
    const activeIdentity = await provider.getIdentity(subject, context);
    const activeReadback = activeIdentity?.status === 'active';
    record('lifecycle-restore-authoritative-readback', activeReadback);
    if (!activeReadback) throw new Error('Restoration was not reflected by the customer authority.');
    const restoredSession = await harness.createSyntheticSession(subject, context);
    const restored = await services.authenticationService.authenticate(restoredSession?.sessionToken, {
      purpose: 'dii-delegated-registration-lifecycle-conformance',
    });
    const restoredOk = Boolean(restored) && restored.identity.id === identityId &&
      restored.identity.status === 'active';
    record('lifecycle-restore-fresh-session', restoredOk);
    if (!restoredOk) throw new Error('Restored identity could not authenticate with a fresh session.');

    await harness.setSyntheticIdentityStatus(subject, 'closed', context);
    const closedIdentity = await provider.getIdentity(subject, context);
    const closedReadback = closedIdentity?.status === 'closed';
    record('lifecycle-close-authoritative-readback', closedReadback);
    if (!closedReadback) throw new Error('Closure was not reflected by the customer authority.');
    const closed = await services.authenticationService.authenticate(restoredSession?.sessionToken, {
      purpose: 'dii-delegated-registration-lifecycle-conformance',
    });
    const closedOk = closed === null;
    record('lifecycle-close-auth-rejection', closedOk);

    let reactivationRejected = false;
    try {
      reactivationRejected = (await harness.setSyntheticIdentityStatus(subject, 'active', context)) === false;
    } catch {
      reactivationRejected = true;
    }
    const stillClosedIdentity = await provider.getIdentity(subject, context);
    const closedStatePreserved = stillClosedIdentity?.status === 'closed';
    const closedReactivationOk = reactivationRejected && closedStatePreserved;
    record('lifecycle-closed-reactivation-rejected', closedReactivationOk);

    let localMutationRejected = false;
    try {
      await services.identityService.setStatus(identityId, 'active');
    } catch (error) {
      localMutationRejected = error?.code === 'IDENTITY_LIFECYCLE_DELEGATED' && error?.status === 409;
    }
    record('dii-lifecycle-mutation-rejected', localMutationRejected);
  } catch {
    for (const id of [
      'positive-registration-create-readback',
      'registration-authentication',
      'registration-cross-tenant-denial',
      'lifecycle-suspend-authoritative-readback',
      'lifecycle-suspend-session-rejection',
      'lifecycle-restore-authoritative-readback',
      'lifecycle-restore-fresh-session',
      'lifecycle-close-authoritative-readback',
      'lifecycle-close-auth-rejection',
      'lifecycle-closed-reactivation-rejected',
      'dii-lifecycle-mutation-rejected',
    ]) {
      if (!checks.some(check => check.id === id)) record(id, false);
    }
  } finally {
    if (typeof subject === 'string' && context) {
      try {
        cleanupPassed = (await harness.deleteSyntheticIdentity(subject, context)) === true;
      } catch {
        cleanupPassed = false;
      }
    }
    record('synthetic-identity-cleanup', cleanupPassed);
  }
  return report();
}
