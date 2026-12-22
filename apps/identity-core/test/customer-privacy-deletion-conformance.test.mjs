import test from 'node:test';
import assert from 'node:assert/strict';
import { runCustomerPrivacyDeletionConformance } from '../src/customer-privacy-deletion-conformance.mjs';

function providerFixture() {
  const fixtures = new Map();
  return {
    fixtures,
    provider: {
      async createPrivacyDeletionFixture({subject}) {
        const fixtureId = 'deletion-fixture-1';
        fixtures.set(fixtureId, {subject});
        return {fixtureId, subject, synthetic:true};
      },
      async requestPrivacyDeletion({fixtureId}) {
        assert.ok(fixtures.has(fixtureId));
        return {status:'pending_deletion', operationId:'delete-op-1'};
      },
      async finalizePrivacyDeletion({operationId}) {
        return {status:'finalized', operationId};
      },
      async inspectPrivacyDeletionState() {
        return {subjectNonAuthenticating:true,dependentRecordsResolved:true,
          credentialsRetired:true,auditIntegrityPreserved:true,unresolvedDependencies:0};
      },
      async createPrivacyDeletionLegalHold() {
        return {holdId:'hold-1'};
      },
      async attemptPrivacyDeletionUnderHold() {
        return {status:'blocked',reason:'legal_hold',destructiveActions:0};
      },
      async createPrivacyDeletionBackup() {
        return {backupId:'backup-1',containsNoDirectIdentifiers:true,
          containsNoCredentials:true,deletionTombstonePresent:true};
      },
      async restorePrivacyDeletionBackup() {
        return {status:'restored',authenticationEnabledBeforeReplay:false};
      },
      async verifyPrivacyDeletionReplay() {
        return {status:'complete',tombstonesApplied:true,idempotent:true,
          authenticationBlockedUntilReplayComplete:true,invalidReplayFailsClosed:true};
      },
      async cleanupPrivacyDeletionFixture({fixtureId}) {
        fixtures.delete(fixtureId);
        return !fixtures.has(fixtureId);
      },
    },
  };
}

test('privacy deletion runner requires lifecycle, hold, backup replay and cleanup evidence', async () => {
  const {provider,fixtures} = providerFixture();
  const report = await runCustomerPrivacyDeletionConformance({
    provider, tenantId:'mdi-conformance-deletion',
    expectedSubject:'synthetic-deletion-user', allowTestWrites:true,
  });
  assert.equal(report.passed,true,JSON.stringify(report.checks.filter(item=>!item.passed)));
  assert.equal(fixtures.size,0);
  assert.deepEqual(report.checks.map(item=>item.id),[
    'isolated-test-write-authorization','privacy-deletion-fixture-created',
    'privacy-deletion-request-scheduled','privacy-deletion-finalized',
    'privacy-deletion-dependent-records-removed','privacy-deletion-legal-hold-enforced',
    'privacy-deletion-backup-propagated','privacy-deletion-restore-replay',
    'privacy-deletion-restore-fail-closed','privacy-deletion-cleanup',
  ]);
});

test('privacy deletion runner fails closed when dependent records remain', async () => {
  const {provider} = providerFixture();
  provider.inspectPrivacyDeletionState = async () => ({
    subjectNonAuthenticating:true, dependentRecordsResolved:false,
    credentialsRetired:true, auditIntegrityPreserved:true, unresolvedDependencies:1,
  });
  const report = await runCustomerPrivacyDeletionConformance({
    provider, tenantId:'mdi-conformance-deletion',
    expectedSubject:'synthetic-deletion-user', allowTestWrites:true,
  });
  assert.equal(report.checks.find(item=>item.id==='privacy-deletion-dependent-records-removed').passed,false);
  assert.equal(report.passed,false);
});

test('privacy deletion runner rejects non-synthetic tenants before provider writes', async () => {
  let called = false;
  const report = await runCustomerPrivacyDeletionConformance({
    provider:{async createPrivacyDeletionFixture(){called=true;}},
    tenantId:'production-tenant', expectedSubject:'synthetic-deletion-user', allowTestWrites:true,
  });
  assert.equal(called,false);
  assert.equal(report.passed,false);
});
