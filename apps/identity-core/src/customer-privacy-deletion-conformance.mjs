import { randomUUID } from 'node:crypto';

const TENANT = /^mdi-conformance-[A-Za-z0-9._:-]{1,100}$/;
const SUBJECT = /^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/;

/**
 * Provider-neutral, test-only deletion conformance.
 *
 * This runner never implements deletion itself. The provider must execute all
 * lifecycle operations inside its isolated synthetic test environment. It
 * does not define retention policy or authorize production finalization.
 */
export async function runCustomerPrivacyDeletionConformance({
  provider, tenantId, expectedSubject, allowTestWrites = false,
}) {
  const checks = [];
  let fixture;
  let cleanupSucceeded = false;
  const record = (id, passed) => checks.push(Object.freeze({ id, passed: passed === true }));
  const report = () => Object.freeze({
    runId: randomUUID(), contractVersion: '1.0.0',
    passed: checks.length > 0 && checks.every(check => check.passed),
    checks: Object.freeze([...checks]),
  });

  if (allowTestWrites !== true || typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
      typeof expectedSubject !== 'string' || !SUBJECT.test(expectedSubject)) {
    record('isolated-test-write-authorization', false);
    return report();
  }
  record('isolated-test-write-authorization', true);

  const required = [
    'createPrivacyDeletionFixture',
    'requestPrivacyDeletion',
    'finalizePrivacyDeletion',
    'inspectPrivacyDeletionState',
    'createPrivacyDeletionLegalHold',
    'attemptPrivacyDeletionUnderHold',
    'createPrivacyDeletionBackup',
    'restorePrivacyDeletionBackup',
    'verifyPrivacyDeletionReplay',
    'cleanupPrivacyDeletionFixture',
  ];
  if (!provider || typeof provider !== 'object' ||
      required.some(name => typeof provider[name] !== 'function')) {
    for (const id of [
      'privacy-deletion-fixture-created', 'privacy-deletion-request-scheduled',
      'privacy-deletion-finalized', 'privacy-deletion-dependent-records-removed',
      'privacy-deletion-legal-hold-enforced', 'privacy-deletion-backup-propagated',
      'privacy-deletion-restore-replay', 'privacy-deletion-restore-fail-closed',
      'privacy-deletion-cleanup',
    ]) record(id, false);
    return report();
  }

  const context = Object.freeze({ tenantId, testOnly: true });
  try {
    fixture = await provider.createPrivacyDeletionFixture({ subject: expectedSubject, context });
    const fixtureId = fixture?.fixtureId;
    const validFixture = typeof fixtureId === 'string' && fixtureId.length > 0 &&
      fixtureId.length <= 128 && fixture?.subject === expectedSubject &&
      fixture?.synthetic === true;
    record('privacy-deletion-fixture-created', validFixture);

    if (validFixture) {
      const request = await provider.requestPrivacyDeletion({ fixtureId, subject: expectedSubject, context });
      const scheduled = request?.status === 'pending_deletion' &&
        typeof request.operationId === 'string' && request.operationId.length > 0 &&
        request.operationId.length <= 128;
      record('privacy-deletion-request-scheduled', scheduled);

      if (scheduled) {
        const finalized = await provider.finalizePrivacyDeletion({
          fixtureId, operationId: request.operationId, context,
        });
        record('privacy-deletion-finalized',
          finalized?.status === 'finalized' && finalized?.operationId === request.operationId);

        const state = await provider.inspectPrivacyDeletionState({ fixtureId, context });
        record('privacy-deletion-dependent-records-removed',
          state?.subjectNonAuthenticating === true &&
          state?.dependentRecordsResolved === true &&
          state?.credentialsRetired === true &&
          state?.auditIntegrityPreserved === true &&
          state?.unresolvedDependencies === 0);

        const hold = await provider.createPrivacyDeletionLegalHold({ subject: expectedSubject, context });
        const holdValid = typeof hold?.holdId === 'string' && hold.holdId.length > 0;
        const heldAttempt = holdValid
          ? await provider.attemptPrivacyDeletionUnderHold({ subject: expectedSubject, holdId: hold.holdId, context })
          : null;
        record('privacy-deletion-legal-hold-enforced',
          holdValid && heldAttempt?.status === 'blocked' &&
          heldAttempt?.reason === 'legal_hold' &&
          heldAttempt?.destructiveActions === 0);

        const backup = await provider.createPrivacyDeletionBackup({ fixtureId, operationId: request.operationId, context });
        const backupValid = typeof backup?.backupId === 'string' && backup.backupId.length > 0 &&
          backup?.containsNoDirectIdentifiers === true && backup?.containsNoCredentials === true;
        record('privacy-deletion-backup-propagated',
          backupValid && backup?.deletionTombstonePresent === true);

        if (backupValid) {
          const restored = await provider.restorePrivacyDeletionBackup({ backupId: backup.backupId, context });
          const replay = await provider.verifyPrivacyDeletionReplay({ backupId: backup.backupId, context });
          record('privacy-deletion-restore-replay',
            restored?.status === 'restored' && replay?.status === 'complete' &&
            replay?.tombstonesApplied === true && replay?.idempotent === true);
          record('privacy-deletion-restore-fail-closed',
            restored?.authenticationEnabledBeforeReplay === false &&
            replay?.authenticationBlockedUntilReplayComplete === true &&
            replay?.invalidReplayFailsClosed === true);
        } else {
          record('privacy-deletion-restore-replay', false);
          record('privacy-deletion-restore-fail-closed', false);
        }
      } else {
        for (const id of [
          'privacy-deletion-finalized', 'privacy-deletion-dependent-records-removed',
          'privacy-deletion-legal-hold-enforced', 'privacy-deletion-backup-propagated',
          'privacy-deletion-restore-replay', 'privacy-deletion-restore-fail-closed',
        ]) record(id, false);
      }
    } else {
      for (const id of [
        'privacy-deletion-request-scheduled', 'privacy-deletion-finalized',
        'privacy-deletion-dependent-records-removed', 'privacy-deletion-legal-hold-enforced',
        'privacy-deletion-backup-propagated', 'privacy-deletion-restore-replay',
        'privacy-deletion-restore-fail-closed',
      ]) record(id, false);
    }
  } catch {
    for (const id of [
      'privacy-deletion-fixture-created', 'privacy-deletion-request-scheduled',
      'privacy-deletion-finalized', 'privacy-deletion-dependent-records-removed',
      'privacy-deletion-legal-hold-enforced', 'privacy-deletion-backup-propagated',
      'privacy-deletion-restore-replay', 'privacy-deletion-restore-fail-closed',
    ]) {
      if (!checks.some(check => check.id === id)) record(id, false);
    }
  } finally {
    if (fixture && typeof fixture.fixtureId === 'string') {
      try {
        cleanupSucceeded = await provider.cleanupPrivacyDeletionFixture({
          fixtureId: fixture.fixtureId, context,
        }) === true;
      } catch {}
    }
    record('privacy-deletion-cleanup', cleanupSucceeded);
  }
  return report();
}
