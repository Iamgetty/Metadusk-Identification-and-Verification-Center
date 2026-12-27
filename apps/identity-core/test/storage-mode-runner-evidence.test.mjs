import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DII_REQUIRED_CONFORMANCE_CHECKS } from '../src/storage-mode-conformance.mjs';
import { normalizeDiiRunnerEvidence } from '../src/storage-mode-runner-evidence.mjs';

function report(ids, passed = true) {
  return {
    runnerId: 'identity-provider',
    report: {
      runId: randomUUID(),
      passed,
      checks: ids.map(id => ({ id, passed })),
    },
  };
}

test('normalizes only explicitly mapped checks from actual runner-shaped output', () => {
  const result = normalizeDiiRunnerEvidence([
    report(['credential-authentication', 'invalid-credential-rejection']),
  ]);
  const authentication = result.checks.find(check => check.id === 'identity.authentication');
  assert.equal(authentication.status, 'observed-pass-unverified');
  assert.equal(authentication.passed, true);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});

test('missing runner checks never become passes', () => {
  const result = normalizeDiiRunnerEvidence([report(['credential-authentication'])]);
  const authentication = result.checks.find(check => check.id === 'identity.authentication');
  assert.equal(authentication.status, 'incomplete');
  assert.equal(authentication.passed, false);
});

test('a failed runner or failed source check fails the mapped capability', () => {
  const failed = report(['credential-authentication', 'invalid-credential-rejection'], false);
  const result = normalizeDiiRunnerEvidence([failed]);
  assert.equal(result.checks.find(check => check.id === 'identity.authentication').status, 'failed');
});

test('capabilities without executable source mappings remain explicitly unqualified', () => {
  const result = normalizeDiiRunnerEvidence([]);
  for (const id of [
    'identity.registration', 'identity.proofing', 'identity.lifecycle',
  ]) {
    const check = result.checks.find(item => item.id === id);
    assert.equal(check.status, 'no-runner-mapping');
    assert.equal(check.passed, false);
  }
  assert.equal(result.checks.length, DII_REQUIRED_CONFORMANCE_CHECKS.length);
});

test('rejects missing run IDs, duplicate runner reports and unknown check IDs', () => {
  const invalid = report(['credential-authentication', 'invalid-credential-rejection']);
  invalid.report.runId = 'not-a-run-id';
  const duplicate = report(['credential-authentication', 'invalid-credential-rejection']);
  const result = normalizeDiiRunnerEvidence([invalid, duplicate, duplicate]);
  assert.ok(result.errors.includes('runner-run-id-missing-or-invalid:identity-provider'));
  assert.ok(result.errors.includes('duplicate-runner-report:identity-provider'));
});

test('does not echo arbitrary runner details, tenant identifiers or credentials', () => {
  const entry = report(['credential-authentication', 'invalid-credential-rejection']);
  entry.report.tenantId = 'private-tenant';
  entry.report.secret = 'private-secret';
  entry.report.checks[0].detail = 'private-detail';
  const result = normalizeDiiRunnerEvidence([entry]);
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes('private-tenant'), false);
  assert.equal(serialized.includes('private-secret'), false);
  assert.equal(serialized.includes('private-detail'), false);
});

test('invalid top-level input fails closed', () => {
  const result = normalizeDiiRunnerEvidence(null);
  assert.equal(result.status, 'not-passed');
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});


test('normalizes the standardized OIDC runner envelope without tenant data', () => {
  const result = normalizeDiiRunnerEvidence([{
    runnerId: 'oidc-provider',
    report: {
      runId: randomUUID(),
      runnerContractVersion: '1.0.0',
      passed: true,
      tenantId: 'must-not-be-returned',
      checks: [
        'authorization-code', 'pkce-s256', 'state-single-use', 'nonce',
        'id-token-signature', 'userinfo-subject', 'durable-session', 'session-revocation',
      ].map(id => ({ id, passed: true })),
    },
  }]);
  assert.equal(result.checks.find(check => check.id === 'oauth.oidc.state-and-consent').status, 'incomplete');
  assert.equal(result.checks.find(check => check.id === 'sessions.validation').status, 'incomplete');
  assert.equal(JSON.stringify(result).includes('must-not-be-returned'), false);
});


test('standalone first-party rejects the superseded external authority runner', () => {
  const result = normalizeDiiRunnerEvidence([{
    runnerId: 'portable-identity',
    report: {
      runId: randomUUID(),
      passed: true,
      checks: [{ id: 'portable-credential-issued', passed: true }],
    },
  }], { storageMode: 'standalone', identityAuthority: 'first-party' });

  assert.equal(result.errors.includes('invalid-runner-report'), false);
  for (const id of [
    'identity.registration', 'identity.proofing', 'identity.lifecycle',
  ]) {
    const check = result.checks.find(item => item.id === id);
    assert.equal(check.status, 'no-runner-mapping', id);
    assert.equal(check.passed, false, id);
  }
  assert.equal(result.productionQualified, false);
});

test('delegated registration rejection is not evidence of successful customer-side registration', () => {
  const result = normalizeDiiRunnerEvidence([
    report(['identity-registration-delegation']),
  ], { storageMode: 'customer-owned', identityAuthority: 'delegated' });
  const registration = result.checks.find(check => check.id === 'identity.registration');
  assert.equal(registration.status, 'incomplete');
  assert.equal(registration.passed, false);
  for (const id of ['identity.proofing', 'identity.lifecycle']) {
    const check = result.checks.find(item => item.id === id);
    assert.equal(check.status, id === 'identity.proofing' ? 'no-runner-mapping' : 'incomplete');
    assert.equal(check.passed, false);
  }
});


test('positive delegated registration and lifecycle map only for customer-owned delegated profile', () => {
  const ids = [
    'positive-registration-create-readback',
    'registration-authentication',
    'registration-cross-tenant-denial',
    'lifecycle-suspend-authoritative-readback',
    'lifecycle-suspend-session-rejection',
    'lifecycle-restore-authoritative-readback',
    'lifecycle-restore-fresh-session',
    'lifecycle-close-authoritative-readback',
    'lifecycle-close-auth-rejection',
    'dii-lifecycle-mutation-rejected',
    'synthetic-identity-cleanup',
  ];
  const result = normalizeDiiRunnerEvidence([
    report(['identity-registration-delegation']),
    {
    runnerId: 'delegated-registration-lifecycle',
    report: {
      runId: randomUUID(),
      passed: true,
      checks: ids.map(id => ({ id, passed: true })),
    },
  }], { storageMode: 'customer-owned', identityAuthority: 'delegated' });
  assert.equal(result.checks.find(check => check.id === 'identity.registration').passed, true);
  assert.equal(result.checks.find(check => check.id === 'identity.lifecycle').passed, true);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});

test('first-party customer-owned registration requires its own repository conformance runner', () => {
  const ids = [
    'first-party-registration-atomic-create',
    'first-party-registration-idempotent-retry',
    'first-party-registration-payload-conflict',
    'first-party-registration-client-isolation',
    'first-party-registration-tenant-isolation',
    'first-party-registration-concurrent-single-subject',
    'first-party-registration-cross-instance-single-subject',
    'first-party-registration-restart-recovery',
    'first-party-registration-service-create-readback',
    'first-party-registration-service-scope-authorization',
    'first-party-registration-service-idempotent-retry',
    'first-party-registration-service-denial-before-write',
    'first-party-registration-credential-exclusion',
    'first-party-registration-no-credential-persistence',
    'first-party-registration-synthetic-cleanup',
  ];
  const result = normalizeDiiRunnerEvidence([{
    runnerId: 'first-party-registration',
    report: { runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })) },
  }], { storageMode: 'customer-owned', identityAuthority: 'first-party' });
  assert.equal(result.errors.length, 0);
  assert.equal(result.checks.find(check => check.id === 'identity.registration').status, 'observed-pass-unverified');
  assert.equal(result.checks.find(check => check.id === 'identity.registration').passed, true);
  for (const id of ['identity.proofing', 'identity.lifecycle']) {
    assert.equal(result.checks.find(check => check.id === id).passed, false, id);
  }
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});

test('first-party registration evidence cannot be borrowed by delegated or other storage profiles', () => {
  const ids = [
    'first-party-registration-atomic-create',
    'first-party-registration-idempotent-retry',
    'first-party-registration-payload-conflict',
    'first-party-registration-client-isolation',
    'first-party-registration-tenant-isolation',
    'first-party-registration-concurrent-single-subject',
    'first-party-registration-cross-instance-single-subject',
    'first-party-registration-restart-recovery',
    'first-party-registration-service-create-readback',
    'first-party-registration-service-scope-authorization',
    'first-party-registration-service-idempotent-retry',
    'first-party-registration-service-denial-before-write',
    'first-party-registration-credential-exclusion',
    'first-party-registration-no-credential-persistence',
    'first-party-registration-synthetic-cleanup',
  ];
  const entry = {
    runnerId: 'first-party-registration',
    report: { runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })) },
  };
  for (const context of [
    { storageMode: 'standalone', identityAuthority: 'first-party' },
    { storageMode: 'customer-owned', identityAuthority: 'delegated' },
    { storageMode: 'metadusk-mis', identityAuthority: 'first-party' },
    { storageMode: 'dii-state-authority', identityAuthority: 'first-party' },
  ]) {
    const result = normalizeDiiRunnerEvidence([entry], context);
    assert.equal(result.checks.find(check => check.id === 'identity.registration').passed, false);
  }
});

test('positive delegated registration and lifecycle do not qualify other profiles', () => {
  const ids = [
    'positive-registration-create-readback',
    'registration-authentication',
    'lifecycle-suspend-session-rejection',
    'lifecycle-restore-fresh-session',
    'lifecycle-close-auth-rejection',
    'synthetic-identity-cleanup',
  ];
  const result = normalizeDiiRunnerEvidence([
    report(['identity-registration-delegation']),
    {
    runnerId: 'delegated-registration-lifecycle',
    report: {
      runId: randomUUID(),
      passed: true,
      checks: ids.map(id => ({ id, passed: true })),
    },
  }], { storageMode: 'metadusk-mis', identityAuthority: 'delegated' });
  for (const id of ['identity.registration', 'identity.lifecycle']) {
    const check = result.checks.find(item => item.id === id);
    assert.equal(check.status, 'no-runner-mapping');
    assert.equal(check.passed, false);
  }
});


test('keeps newly mapped capabilities incomplete until real runner reports are supplied', () => {
  const result = normalizeDiiRunnerEvidence([]);
  for (const id of ['sessions.expiry', 'audit.history', 'privacy.export', 'privacy.deletion']) {
    const check = result.checks.find(item => item.id === id);
    assert.equal(check.status, 'incomplete');
    assert.equal(check.passed, false);
  }
});

test('maps session expiry only from an explicit expired-session provider assertion', () => {
  const valid = normalizeDiiRunnerEvidence([report(['expired-session-rejection', 'expired-session-fixture-cleanup'])]);
  const expiry = valid.checks.find(check => check.id === 'sessions.expiry');
  assert.equal(expiry.status, 'observed-pass-unverified');
  assert.equal(expiry.passed, true);
  const missing = normalizeDiiRunnerEvidence([report([])]);
  assert.equal(missing.checks.find(check => check.id === 'sessions.expiry').status, 'incomplete');
});

test('maps audit history only from the complete explicit audit-history runner output', () => {
  const ids = ['audit-fixture-created','audit-actor-subject-linkage','audit-tenant-isolation',
    'audit-append-only','audit-tamper-detection','audit-sensitive-data-redaction','audit-fixture-cleanup'];
  const entry = { runnerId:'audit-history', report:{runId:randomUUID(),passed:true,checks:ids.map(id=>({id,passed:true}))} };
  const complete = normalizeDiiRunnerEvidence([entry]);
  const audit = complete.checks.find(check=>check.id==='audit.history');
  assert.equal(audit.status,'observed-pass-unverified');
  assert.equal(audit.passed,true);
  assert.equal(complete.evidenceAuthenticated,false);
  assert.equal(complete.productionQualified,false);
  const missing = normalizeDiiRunnerEvidence([{...entry,report:{...entry.report,checks:entry.report.checks.slice(0,-1)}}]);
  assert.equal(missing.checks.find(check=>check.id==='audit.history').status,'incomplete');
});

test('maps privacy export only from complete explicit privacy-export runner output', () => {
  const ids = ['privacy-export-fixture-created','privacy-export-subject-binding',
    'privacy-export-completeness','privacy-export-tenant-isolation','privacy-export-data-minimization',
    'privacy-export-no-credential-material','privacy-export-cleanup'];
  const entry = { runnerId:'privacy-export', report:{runId:randomUUID(),passed:true,checks:ids.map(id=>({id,passed:true}))} };
  const complete = normalizeDiiRunnerEvidence([entry]);
  const privacyExport = complete.checks.find(check=>check.id==='privacy.export');
  assert.equal(privacyExport.status,'observed-pass-unverified');
  assert.equal(privacyExport.passed,true);
  assert.equal(complete.evidenceAuthenticated,false);
  assert.equal(complete.productionQualified,false);
  const missing = normalizeDiiRunnerEvidence([{...entry,report:{...entry.report,checks:entry.report.checks.slice(0,-1)}}]);
  assert.equal(missing.checks.find(check=>check.id==='privacy.export').status,'incomplete');
});

test('maps privacy deletion only from complete explicit lifecycle and restore runner output', () => {
  const ids = ['privacy-deletion-fixture-created','privacy-deletion-request-scheduled',
    'privacy-deletion-finalized','privacy-deletion-dependent-records-removed',
    'privacy-deletion-legal-hold-enforced','privacy-deletion-backup-propagated',
    'privacy-deletion-restore-replay','privacy-deletion-restore-fail-closed','privacy-deletion-cleanup'];
  const entry = { runnerId:'privacy-deletion', report:{runId:randomUUID(),passed:true,checks:ids.map(id=>({id,passed:true}))} };
  const complete = normalizeDiiRunnerEvidence([entry]);
  const deletion = complete.checks.find(check=>check.id==='privacy.deletion');
  assert.equal(deletion.status,'observed-pass-unverified');
  assert.equal(deletion.passed,true);
  assert.equal(complete.evidenceAuthenticated,false);
  assert.equal(complete.productionQualified,false);
  const missing = normalizeDiiRunnerEvidence([{...entry,report:{...entry.report,checks:entry.report.checks.slice(0,-1)}}]);
  assert.equal(missing.checks.find(check=>check.id==='privacy.deletion').status,'incomplete');
});


test('maps portable proofing and lifecycle only to the explicit DII State Authority first-party profile', () => {
  const ids = [
    'portable-credential-issued', 'portable-proofing-result-bound',
    'portable-holder-proof-presentation', 'portable-credential-revocation-and-session-invalidation',
    'portable-credential-recovery-and-key-rotation', 'portable-privacy-export',
    'portable-privacy-deletion', 'portable-audit-receipt', 'portable-audit-history-readback',
    'portable-audit-history-signature-verification', 'portable-audit-history-merkle-inclusion',
    'portable-audit-history-append-only-integrity', 'portable-oidc-session-expiry',
  ];
  const entry = { runnerId: 'portable-identity', report: {
    runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })),
  } };
  const stateAuthority = normalizeDiiRunnerEvidence([entry], {
    storageMode: 'dii-state-authority', identityAuthority: 'first-party',
  });
  for (const id of [
    'identity.registration', 'identity.proofing', 'identity.authentication',
    'identity.lifecycle', 'sessions.validation', 'sessions.expiry',
    'sessions.revocation', 'audit.history', 'privacy.export', 'privacy.deletion',
  ]) {
    assert.equal(stateAuthority.checks.find(item => item.id === id).passed, true, id);
  }
  assert.equal(stateAuthority.evidenceAuthenticated, false);
  assert.equal(stateAuthority.productionQualified, false);

  for (const context of [
    { storageMode: 'standalone', identityAuthority: 'first-party' },
    { storageMode: 'customer-owned', identityAuthority: 'first-party' },
    { storageMode: 'metadusk-mis', identityAuthority: 'first-party' },
    { storageMode: 'dii-state-authority', identityAuthority: 'delegated' },
  ]) {
    const isolated = normalizeDiiRunnerEvidence([entry], context);
    assert.equal(isolated.checks.find(item => item.id === 'identity.proofing').passed, false);
    assert.equal(isolated.checks.find(item => item.id === 'identity.lifecycle').passed, false);
  }
});


test('portable authority observations cannot be borrowed by any other profile', () => {
  const ids = [
    'portable-credential-issued', 'portable-proofing-result-bound',
    'portable-holder-proof-presentation', 'portable-credential-revocation-and-session-invalidation',
    'portable-credential-recovery-and-key-rotation', 'portable-privacy-export',
    'portable-privacy-deletion', 'portable-audit-receipt', 'portable-audit-history-readback',
    'portable-audit-history-signature-verification', 'portable-audit-history-merkle-inclusion',
    'portable-audit-history-append-only-integrity', 'portable-oidc-session-expiry',
  ];
  const entry = { runnerId: 'portable-identity', report: {
    runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })),
  } };
  for (const context of [
    { storageMode: 'standalone', identityAuthority: 'first-party' },
    { storageMode: 'customer-owned', identityAuthority: 'first-party' },
    { storageMode: 'metadusk-mis', identityAuthority: 'first-party' },
    { storageMode: 'dii-state-authority', identityAuthority: 'delegated' },
    { storageMode: 'customer-owned', identityAuthority: 'delegated' },
  ]) {
    const result = normalizeDiiRunnerEvidence([entry], context);
    for (const id of [
      'identity.registration', 'identity.proofing', 'identity.authentication',
      'identity.lifecycle', 'sessions.validation', 'sessions.expiry',
      'sessions.revocation', 'audit.history', 'privacy.export', 'privacy.deletion',
    ]) {
      assert.equal(result.checks.find(check => check.id === id).passed, false,
        context.storageMode + ':' + context.identityAuthority + ':' + id);
    }
  }
});


test('accepts portable OIDC state assertions without promoting the incomplete OIDC profile', () => {
  const ids = [
    'portable-oidc-consent-roundtrip',
    'portable-oidc-revoked-consent-scope-reset',
    'portable-oidc-pending-consent-identity-binding',
    'portable-oidc-oidc-state-nonce-binding',
    'portable-oidc-pkce-challenge-binding',
    'portable-oidc-pending-consent-single-use',
    'portable-oidc-pending-consent-concurrency',
    'portable-oidc-pending-consent-expiry',
    'portable-oidc-authorization-code-client-redirect-binding',
    'portable-oidc-authorization-code-single-use',
    'portable-oidc-authorization-code-pkce-nonce-binding',
    'portable-oidc-authorization-code-concurrency',
    'portable-oidc-authorization-code-expiry',
    'portable-oidc-token-revocation-persistence',
    'portable-oidc-consent-revocation-cascade',
    'portable-oidc-issued-token-after-consent-revocation',
    'portable-oidc-revocation-recording-race',
    'portable-oidc-tenant-isolation',
    'portable-oidc-provider-state-conformance',
    'portable-oidc-test-state-cleanup',
  ];
  const result = normalizeDiiRunnerEvidence([{
    runnerId: 'portable-identity',
    report: { runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })) },
  }], { storageMode: 'dii-state-authority', identityAuthority: 'first-party' });
  assert.equal(result.errors.length, 0);
  assert.equal(result.checks.find(check => check.id === 'oauth.oidc.state-and-consent').passed, false);
  assert.equal(result.checks.find(check => check.id === 'oauth.oidc.state-and-consent').status, 'incomplete');
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});


test('first-party OIDC profile requires complete consent metadata and live authorization-code runner evidence', () => {
  const metadataChecks = [
    'consent-roundtrip',
    'oidc-state-nonce-binding',
    'pkce-challenge-binding',
    'pending-consent-single-use',
    'pending-consent-expiry',
    'authorization-code-single-use',
    'authorization-code-expiry',
    'token-revocation-persistence',
    'consent-revocation-cascade',
  ];
  const oidcChecks = [
    'authorization-code',
    'pkce-s256',
    'state-single-use',
    'nonce',
    'id-token-signature',
    'userinfo-subject',
    'durable-session',
    'session-revocation',
  ];
  const result = normalizeDiiRunnerEvidence([
    { runnerId: 'metadata', report: {
      runId: randomUUID(), passed: true,
      checks: metadataChecks.map(id => ({ id, passed: true })),
    } },
    { runnerId: 'oidc-provider', report: {
      runId: randomUUID(), passed: true,
      checks: oidcChecks.map(id => ({ id, passed: true })),
    } },
  ], { storageMode: 'dii-state-authority', identityAuthority: 'first-party' });
  const oidc = result.checks.find(check => check.id === 'oauth.oidc.state-and-consent');
  assert.equal(oidc.status, 'observed-pass-unverified');
  assert.equal(oidc.passed, true);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);

  const incompleteProvider = normalizeDiiRunnerEvidence([
    { runnerId: 'metadata', report: {
      runId: randomUUID(), passed: true,
      checks: metadataChecks.map(id => ({ id, passed: true })),
    } },
    { runnerId: 'oidc-provider', report: {
      runId: randomUUID(), passed: true,
      checks: oidcChecks.filter(id => id !== 'userinfo-subject').map(id => ({ id, passed: true })),
    } },
  ], { storageMode: 'dii-state-authority', identityAuthority: 'first-party' });
  assert.equal(incompleteProvider.checks.find(check => check.id === 'oauth.oidc.state-and-consent').status, 'incomplete');
});


test('rejects aggregate pass when any emitted runner check failed', () => {
  const entry = report(['credential-authentication', 'invalid-credential-rejection'], true);
  entry.report.checks[1].passed = false;
  const result = normalizeDiiRunnerEvidence([entry]);
  assert.ok(result.errors.includes('runner-report-pass-state-inconsistent:identity-provider'));
  assert.equal(result.checks.find(check => check.id === 'identity.authentication').passed, false);
  assert.equal(result.evidenceAuthenticated, false);
  assert.equal(result.productionQualified, false);
});

test('rejects aggregate failure when every emitted runner check passed', () => {
  const entry = report(['credential-authentication', 'invalid-credential-rejection'], false);
  entry.report.checks.forEach(check => { check.passed = true; });
  const result = normalizeDiiRunnerEvidence([entry]);
  assert.ok(result.errors.includes('runner-report-pass-state-inconsistent:identity-provider'));
  assert.equal(result.checks.find(check => check.id === 'identity.authentication').passed, false);
});

test('rejects empty runner check envelopes instead of accepting an aggregate pass', () => {
  const entry = report([], true);
  const result = normalizeDiiRunnerEvidence([entry]);
  assert.ok(result.errors.includes('runner-report-pass-state-inconsistent:identity-provider'));
  assert.equal(result.checks.find(check => check.id === 'identity.authentication').passed, false);
});
