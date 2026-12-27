/**
 * Normalizes output emitted by the existing DII synthetic conformance runners.
 *
 * This is a coverage adapter, not a test executor or evidence authenticator.
 * A normalized observation must never be promoted to a production qualification.
 */
import { DII_REQUIRED_CONFORMANCE_CHECKS } from './storage-mode-conformance.mjs';

export const DII_RUNNER_EVIDENCE_VERSION = '1.0.0';

const RUNNER_CHECKS = Object.freeze({
  'audit-history': Object.freeze([
    'isolated-test-write-authorization', 'audit-fixture-created', 'audit-actor-subject-linkage',
    'audit-tenant-isolation', 'audit-append-only', 'audit-tamper-detection',
    'audit-sensitive-data-redaction', 'audit-fixture-cleanup',
  ]),
  'privacy-export': Object.freeze([
    'isolated-test-write-authorization', 'privacy-export-fixture-created', 'privacy-export-subject-binding',
    'privacy-export-completeness', 'privacy-export-tenant-isolation', 'privacy-export-data-minimization',
    'privacy-export-no-credential-material', 'privacy-export-cleanup',
  ]),
  'privacy-deletion': Object.freeze([
    'isolated-test-write-authorization', 'privacy-deletion-fixture-created',
    'privacy-deletion-request-scheduled', 'privacy-deletion-finalized',
    'privacy-deletion-dependent-records-removed', 'privacy-deletion-legal-hold-enforced',
    'privacy-deletion-backup-propagated', 'privacy-deletion-restore-replay',
    'privacy-deletion-restore-fail-closed', 'privacy-deletion-cleanup',
  ]),
  'identity-provider': Object.freeze([
    'isolated-test-write-authorization', 'provider-contract', 'provider-health',
    'identity-registration-delegation', 'credential-authentication', 'invalid-credential-rejection',
    'session-verification', 'session-tenant-isolation', 'expired-session-rejection', 'expired-session-fixture-cleanup', 'identity-lookup',
    'tenant-isolation', 'invalid-session-rejection', 'profile-update-and-restore',
    'session-revocation', 'revocation-enforcement',
  ]),
  'account-security': Object.freeze([
    'isolated-test-write-authorization', 'session-revocation-observation',
    'provider-contract', 'generic-recovery-responses', 'password-reset-tenant-binding',
    'recovery-token-purpose-binding', 'password-reset-expiry',
    'password-reset-single-use-concurrency', 'password-reset-replay',
    'password-reset-subject-binding', 'password-reset-session-revocation',
    'email-verification-tenant-binding', 'email-verification-single-use-concurrency',
    'email-verification-subject-binding', 'email-verification-replay',
    'mfa-enrollment-challenge', 'mfa-challenge-tenant-subject-binding',
    'mfa-challenge-expiry', 'mfa-enrollment-single-use-concurrency',
    'mfa-enrollment-replay', 'recovery-code-hash-storage',
    'recovery-code-tenant-binding', 'recovery-code-single-use-concurrency',
    'recovery-code-replay', 'totp-step-up-single-use', 'totp-step-up-replay',
    'mfa-disable-session-revocation',
  ]),
  'metadata': Object.freeze([
    'isolated-test-write-authorization', 'synthetic-fixtures', 'provider-contract',
    'provider-health', 'consent-roundtrip', 'revoked-consent-scope-reset',
    'pending-consent-identity-binding', 'oidc-state-nonce-binding',
    'pkce-challenge-binding', 'pending-consent-single-use',
    'pending-consent-concurrency', 'pending-consent-expiry',
    'authorization-code-client-redirect-binding', 'authorization-code-single-use',
    'authorization-code-pkce-nonce-binding', 'authorization-code-concurrency',
    'authorization-code-expiry', 'token-revocation-persistence',
    'consent-revocation-cascade', 'issued-token-after-consent-revocation',
    'revocation-recording-race', 'tenant-isolation', 'provider-state-conformance',
    'test-state-cleanup', 'application-create-read-list-authenticate',
    'application-secret-rotation', 'application-owner-binding',
    'application-registry-conformance', 'organisation-membership-lifecycle',
    'organisation-registry-conformance', 'service-identity-lifecycle',
    'service-identity-conformance', 'federation-resource-lifecycle',
    'federation-registry-conformance', 'metadata-tenant-isolation',
    'metadata-test-cleanup',
  ]),
  'rate-limiter': Object.freeze([
    'isolated-test-write-authorization', 'synthetic-fixtures', 'provider-contract',
    'provider-health-', 'authentication-login-atomic-limit',
    'password-reset-ip-limit', 'password-reset-subject-limit',
    'unknown-action-rejected', 'rate-limit-execution',
    'restart-test-authorization', 'restart-counter-seeding',
    'restart-provider-health', 'restart-counter-durability',
  ]),
  'signing': Object.freeze([
    'test-signing-authorization', 'provider-contract', 'provider-health',
    'public-key-set', 'sign-and-verify', 'signature-tamper-rejection',
    'unknown-key-rejection', 'wrong-algorithm-rejection',
    'signing-provider-outage-fails-closed', 'malformed-signature-rejected',
    'key-rotation-overlap',
  ]),
  'oidc-provider': Object.freeze([
    'authorization-code', 'pkce-s256', 'state-single-use', 'nonce',
    'id-token-signature', 'userinfo-subject', 'durable-session', 'session-revocation',
  ]),
  'portable-identity': Object.freeze([
    'portable-credential-issued', 'portable-proofing-result-bound',
    'portable-holder-proof-presentation', 'portable-credential-revocation-and-session-invalidation',
    'portable-credential-recovery-and-key-rotation', 'portable-privacy-export',
    'portable-privacy-deletion', 'portable-audit-receipt',
    'portable-audit-history-readback', 'portable-audit-history-signature-verification',
    'portable-audit-history-merkle-inclusion', 'portable-audit-history-append-only-integrity',
    'portable-oidc-session-expiry',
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
  ]),
  'delegated-registration-lifecycle': Object.freeze([
    'positive-registration-create-readback', 'registration-authentication', 'registration-cross-tenant-denial',
    'lifecycle-suspend-authoritative-readback', 'lifecycle-suspend-session-rejection',
    'lifecycle-restore-authoritative-readback', 'lifecycle-restore-fresh-session',
    'lifecycle-close-authoritative-readback', 'lifecycle-close-auth-rejection',
    'dii-lifecycle-mutation-rejected', 'synthetic-identity-cleanup',
  ]),
  'first-party-registration': Object.freeze([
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
  ]),
  'webauthn': Object.freeze([
    'synthetic-webauthn-fixtures', 'provider-contract', 'registration-challenge-expiry',
    'registration-options', 'registration-tenant-subject-binding',
    'registration-cryptographic-negative-vectors',
    'registration-single-use-concurrency', 'registration-replay',
    'assertion-options', 'assertion-tenant-subject-binding',
    'assertion-cryptographic-negative-vectors', 'assertion-single-use-concurrency',
    'assertion-replay', 'session-revocation-after-disable',
  ]),
});

const SHARED_CHECK_SOURCES = Object.freeze({
  'identity.registration': [
    ['portable-identity', ['portable-credential-issued', 'portable-proofing-result-bound']],
    ['identity-provider', ['identity-registration-delegation']],
    ['delegated-registration-lifecycle', ['positive-registration-create-readback', 'registration-authentication', 'registration-cross-tenant-denial', 'synthetic-identity-cleanup']],
    ['first-party-registration', [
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
    ]],
  ],
  'identity.proofing': [
    ['portable-identity', ['portable-proofing-result-bound', 'portable-holder-proof-presentation']],
  ],
  'identity.authentication': [
    ['portable-identity', ['portable-holder-proof-presentation']],
    ['identity-provider', ['credential-authentication', 'invalid-credential-rejection']],
  ],
  'identity.lifecycle': [
    ['portable-identity', ['portable-credential-revocation-and-session-invalidation',
      'portable-credential-recovery-and-key-rotation', 'portable-privacy-deletion']],
    ['delegated-registration-lifecycle', [
      'lifecycle-suspend-authoritative-readback', 'lifecycle-suspend-session-rejection',
      'lifecycle-restore-authoritative-readback', 'lifecycle-restore-fresh-session',
      'lifecycle-close-authoritative-readback', 'lifecycle-close-auth-rejection',
      'dii-lifecycle-mutation-rejected', 'synthetic-identity-cleanup',
    ]],
  ],
  'mfa.enrollment': [
    ['account-security', ['mfa-enrollment-challenge', 'mfa-enrollment-single-use-concurrency', 'mfa-enrollment-replay']],
    ['webauthn', ['registration-options', 'registration-tenant-subject-binding', 'registration-replay']],
  ],
  'mfa.challenge': [
    ['account-security', ['mfa-challenge-tenant-subject-binding', 'mfa-challenge-expiry', 'totp-step-up-single-use', 'totp-step-up-replay']],
    ['webauthn', ['assertion-options', 'assertion-tenant-subject-binding', 'assertion-replay']],
  ],
  'mfa.recovery': [
    ['account-security', ['recovery-code-hash-storage', 'recovery-code-tenant-binding', 'recovery-code-single-use-concurrency', 'recovery-code-replay']],
  ],
  'sessions.validation': [
    ['portable-identity', ['portable-holder-proof-presentation']],
    ['identity-provider', ['session-verification', 'invalid-session-rejection']],
    ['oidc-provider', ['durable-session', 'userinfo-subject']],
  ],
  'sessions.expiry': [
    ['portable-identity', ['portable-oidc-session-expiry']],
    ['identity-provider', ['expired-session-rejection', 'expired-session-fixture-cleanup']],
  ],
  'sessions.revocation': [
    ['portable-identity', ['portable-credential-revocation-and-session-invalidation']],
    ['identity-provider', ['session-revocation', 'revocation-enforcement']],
    ['account-security', ['password-reset-session-revocation', 'mfa-disable-session-revocation']],
    ['webauthn', ['session-revocation-after-disable']],
    ['oidc-provider', ['session-revocation']],
  ],
  'oauth.oidc.state-and-consent': [
    ['metadata', ['consent-roundtrip', 'oidc-state-nonce-binding', 'pkce-challenge-binding', 'pending-consent-single-use', 'pending-consent-expiry', 'authorization-code-single-use', 'authorization-code-expiry', 'token-revocation-persistence', 'consent-revocation-cascade']],
    ['oidc-provider', ['authorization-code', 'pkce-s256', 'state-single-use', 'nonce', 'id-token-signature', 'userinfo-subject', 'durable-session', 'session-revocation']],
  ],
  'audit.history': [
    ['portable-identity', ['portable-audit-receipt', 'portable-audit-history-readback',
      'portable-audit-history-signature-verification', 'portable-audit-history-merkle-inclusion',
      'portable-audit-history-append-only-integrity']],
    ['audit-history', ['audit-fixture-created', 'audit-actor-subject-linkage',
      'audit-tenant-isolation', 'audit-append-only', 'audit-tamper-detection',
      'audit-sensitive-data-redaction', 'audit-fixture-cleanup']],
  ],
  'privacy.export': [
    ['portable-identity', ['portable-privacy-export']],
    ['privacy-export', ['privacy-export-fixture-created', 'privacy-export-subject-binding',
      'privacy-export-completeness', 'privacy-export-tenant-isolation', 'privacy-export-data-minimization',
      'privacy-export-no-credential-material', 'privacy-export-cleanup']],
  ],
  'privacy.deletion': [
    ['portable-identity', ['portable-privacy-deletion']],
    ['privacy-deletion', ['privacy-deletion-fixture-created', 'privacy-deletion-request-scheduled',
      'privacy-deletion-finalized', 'privacy-deletion-dependent-records-removed',
      'privacy-deletion-legal-hold-enforced', 'privacy-deletion-backup-propagated',
      'privacy-deletion-restore-replay', 'privacy-deletion-restore-fail-closed',
      'privacy-deletion-cleanup']],
  ],
  'tenant.isolation': [
    ['identity-provider', ['session-tenant-isolation', 'tenant-isolation']],
    ['metadata', ['metadata-tenant-isolation', 'tenant-isolation']],
    ['account-security', ['password-reset-tenant-binding', 'mfa-challenge-tenant-subject-binding', 'recovery-code-tenant-binding']],
  ],
  'abuse.controls': [
    ['rate-limiter', ['authentication-login-atomic-limit', 'password-reset-ip-limit', 'password-reset-subject-limit', 'rate-limit-execution', 'restart-counter-durability']],
  ],
  signing: [
    ['signing', ['sign-and-verify', 'signature-tamper-rejection', 'unknown-key-rejection', 'wrong-algorithm-rejection', 'malformed-signature-rejected']],
  ],
  'signing.key-rotation': [
    ['signing', ['key-rotation-overlap']],
  ],
});

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/**
 * Accepts parsed JSON output captured directly from named runner processes.
 * The caller must preserve the original runner output and invocation metadata.
 * No storage mode or authority is inferred here.
 */
function sharedSourcesFor(checkId, context = {}) {
  const portable = context.storageMode === 'dii-state-authority' &&
    context.identityAuthority === 'first-party';
  const delegated = context.storageMode === 'customer-owned' &&
    context.identityAuthority === 'delegated';
  const firstPartyCustomer = context.storageMode === 'customer-owned' &&
    context.identityAuthority === 'first-party';

  if (checkId === 'identity.registration' && !portable && !delegated && !firstPartyCustomer) return [];
  if (checkId === 'identity.lifecycle' && !portable && !delegated) return [];
  if (checkId === 'identity.proofing' && !portable) return [];

  const sources = SHARED_CHECK_SOURCES[checkId] ?? [];
  // Portable authority evidence is accepted only for the DII State Authority
  // × first-party profile. For that profile, use its own end-to-end runner
  // rather than requiring unrelated provider-specific runners to duplicate
  // the same capability. Other profiles cannot borrow portable observations.
  if (sources.some(([runnerId]) => runnerId === 'portable-identity')) {
    return sources.filter(([runnerId]) => portable
      ? runnerId === 'portable-identity'
      : runnerId !== 'portable-identity' &&
        (runnerId !== 'identity-provider' || !firstPartyCustomer) &&
        (runnerId !== 'delegated-registration-lifecycle' || delegated) &&
        (runnerId !== 'first-party-registration' || firstPartyCustomer) &&
        (checkId !== 'identity.lifecycle' || delegated));
  }
  return sources;
}

export function normalizeDiiRunnerEvidence(reports, context = {}) {
  const errors = [];
  const accepted = new Map();
  if (!Array.isArray(reports)) {
    return Object.freeze({
      contractVersion: DII_RUNNER_EVIDENCE_VERSION,
      status: 'not-passed',
      evidenceAuthenticated: false,
      productionQualified: false,
      errors: Object.freeze(['reports-must-be-an-array']),
      checks: Object.freeze([]),
    });
  }

  for (const entry of reports) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
        !Object.hasOwn(RUNNER_CHECKS, entry.runnerId) ||
        !entry.report || typeof entry.report !== 'object' || Array.isArray(entry.report)) {
      errors.push('invalid-runner-report');
      continue;
    }
    const { runnerId, report } = entry;
    if (typeof report.runId !== 'string' || !UUID.test(report.runId)) {
      errors.push('runner-run-id-missing-or-invalid:' + runnerId);
      continue;
    }
    if (accepted.has(runnerId)) {
      errors.push('duplicate-runner-report:' + runnerId);
      continue;
    }
    if (!Array.isArray(report.checks) || typeof report.passed !== 'boolean') {
      errors.push('runner-report-shape-invalid:' + runnerId);
      continue;
    }
    const allowed = new Set(RUNNER_CHECKS[runnerId]);
    const observed = new Map();
    for (const check of report.checks) {
      if (!check || typeof check !== 'object' || Array.isArray(check) ||
          typeof check.id !== 'string' || !allowed.has(check.id) ||
          typeof check.passed !== 'boolean') {
        errors.push('runner-check-invalid:' + runnerId);
        continue;
      }
      if (observed.has(check.id)) {
        errors.push('runner-check-duplicate:' + runnerId + ':' + check.id);
        continue;
      }
      observed.set(check.id, check.passed);
    }
    // A runner's aggregate result is part of the evidence contract. Do not
    // allow a malformed or forged envelope to claim success while any emitted
    // check failed (or claim failure while every emitted check passed).
    const checksPassed = observed.size > 0 && [...observed.values()].every(value => value === true);
    if (report.passed !== checksPassed) {
      errors.push('runner-report-pass-state-inconsistent:' + runnerId);
      continue;
    }
    accepted.set(runnerId, Object.freeze({
      runId: report.runId,
      reportPassed: report.passed,
      checks: observed,
    }));
  }

  const checks = DII_REQUIRED_CONFORMANCE_CHECKS.map(checkId => {
    const requirements = sharedSourcesFor(checkId, context);
    if (requirements.length === 0) {
      return Object.freeze({ id: checkId, status: 'no-runner-mapping', passed: false, sourceRuns: Object.freeze([]) });
    }
    const sourceRuns = [];
    let complete = true;
    let passed = true;
    for (const [runnerId, requiredIds] of requirements) {
      const source = accepted.get(runnerId);
      if (!source) {
        complete = false;
        passed = false;
        continue;
      }
      sourceRuns.push(Object.freeze({ runnerId, runId: source.runId }));
      if (source.reportPassed !== true) passed = false;
      for (const id of requiredIds) {
        if (!source.checks.has(id)) {
          complete = false;
          passed = false;
        } else if (source.checks.get(id) !== true) {
          passed = false;
        }
      }
    }
    return Object.freeze({
      id: checkId,
      status: !complete ? 'incomplete' : passed ? 'observed-pass-unverified' : 'failed',
      passed: complete && passed,
      sourceRuns: Object.freeze(sourceRuns),
    });
  });

  return Object.freeze({
    contractVersion: DII_RUNNER_EVIDENCE_VERSION,
    status: errors.length === 0 && checks.every(check => check.passed) ? 'coverage-complete-unverified' : 'incomplete-or-failed',
    evidenceAuthenticated: false,
    productionQualified: false,
    errors: Object.freeze(errors),
    checks: Object.freeze(checks),
  });
}
