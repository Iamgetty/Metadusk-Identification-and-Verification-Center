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
    'sessions.expiry', 'audit.history', 'privacy.export', 'privacy.deletion',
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


test('maps standalone first-party registration, proofing, lifecycle, expiry and privacy only to executed portable authority checks', () => {
  const result = normalizeDiiRunnerEvidence([{
    runnerId: 'portable-identity',
    report: {
      runId: randomUUID(),
      passed: true,
      checks: [
        'portable-credential-issued',
        'portable-proofing-result-bound',
        'portable-credential-revocation-and-session-invalidation',
        'portable-credential-recovery-and-key-rotation',
        'portable-oidc-session-expiry',
        'portable-privacy-export',
        'portable-privacy-deletion',
      ].map(id => ({ id, passed: true })),
    },
  }], { storageMode: 'standalone', identityAuthority: 'first-party' });
  for (const id of [
    'identity.registration', 'identity.proofing', 'identity.lifecycle',
    'sessions.expiry', 'privacy.export', 'privacy.deletion',
  ]) {
    assert.equal(result.checks.find(check => check.id === id).passed, true, id);
  }
  assert.equal(result.checks.find(check => check.id === 'audit.history').passed, false);
});

test('delegated registration maps only to the delegated provider runner; proofing and lifecycle remain incomplete', () => {
  const result = normalizeDiiRunnerEvidence([
    report(['identity-registration-delegation']),
  ], { storageMode: 'customer-owned', identityAuthority: 'delegated' });
  assert.equal(result.checks.find(check => check.id === 'identity.registration').passed, true);
  for (const id of ['identity.proofing', 'identity.lifecycle']) {
    assert.equal(result.checks.find(check => check.id === id).passed, false);
  }
});

test('maps portable audit history only when receipt, readback, signature, inclusion and append-only checks pass', () => {
  const ids = [
    'portable-audit-receipt',
    'portable-audit-history-readback',
    'portable-audit-history-signature-verification',
    'portable-audit-history-merkle-inclusion',
    'portable-audit-history-append-only-integrity',
  ];
  const passing = normalizeDiiRunnerEvidence([{
    runnerId: 'portable-identity',
    report: { runId: randomUUID(), passed: true, checks: ids.map(id => ({ id, passed: true })) },
  }], { storageMode: 'standalone', identityAuthority: 'first-party' });
  assert.equal(passing.checks.find(check => check.id === 'audit.history').status, 'observed-pass-unverified');
  assert.equal(passing.checks.find(check => check.id === 'audit.history').passed, true);
  assert.deepEqual(passing.errors, []);

  const witnessPending = normalizeDiiRunnerEvidence([{
    runnerId: 'portable-identity',
    report: {
      runId: randomUUID(),
      passed: false,
      checks: ids.map(id => ({ id, passed: id !== 'portable-audit-history-append-only-integrity' })),
    },
  }], { storageMode: 'standalone', identityAuthority: 'first-party' });
  const audit = witnessPending.checks.find(check => check.id === 'audit.history');
  assert.equal(audit.status, 'failed');
  assert.equal(audit.passed, false);
  assert.deepEqual(witnessPending.errors, []);
});

test('portable first-party evidence does not qualify customer-owned or MIS cells', () => {
  const entry = {
    runnerId: 'portable-identity',
    report: {
      runId: randomUUID(), passed: true,
      checks: ['portable-credential-issued'].map(id => ({ id, passed: true })),
    },
  };
  for (const storageMode of ['customer-owned', 'metadusk-mis']) {
    const result = normalizeDiiRunnerEvidence([entry], { storageMode, identityAuthority: 'first-party' });
    assert.equal(result.checks.find(check => check.id === 'identity.registration').passed, false);
  }
});
