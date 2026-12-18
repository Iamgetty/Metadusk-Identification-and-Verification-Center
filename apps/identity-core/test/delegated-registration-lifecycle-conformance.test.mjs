import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { runDelegatedRegistrationLifecycleConformance } from '../src/delegated-registration-lifecycle-conformance.mjs';

function fixture({ cleanup = true, allowClosedReactivation = false, subjectOverride } = {}) {
  const identities = new Map();
  const sessions = new Map();
  let credentialAuthenticationCalls = 0;
  let closeCalls = 0;
  let deleteCalls = 0;
  const provider = {
    contractVersion: '2.0.0',
    async authenticate() {
      credentialAuthenticationCalls += 1;
      throw new Error('Credential authentication must not be called by this runner.');
    },
    async verifySession(token, context) {
      const session = sessions.get(token);
      if (!session || session.tenantId !== context?.tenantId) return null;
      return {
        subject: session.subject,
        authTime: session.authTime,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
    },
    async revokeSession(token) {
      return sessions.delete(token);
    },
    async getIdentity(subject, context) {
      if (context?.tenantId !== 'mdi-conformance-customer') return null;
      return identities.get(subject) ?? null;
    },
    async updateProfile() {
      return null;
    },
  };
  const harness = {
    provider,
    async createSyntheticIdentity(input, context) {
      assert.equal(context.tenantId, 'mdi-conformance-customer');
      const subject = subjectOverride ?? ('synthetic-' + randomUUID());
      identities.set(subject, {
        subject,
        email: input.email,
        displayName: input.displayName,
        status: 'active',
      });
      return { subject };
    },
    async setSyntheticIdentityStatus(subject, status, context) {
      assert.equal(context.tenantId, 'mdi-conformance-customer');
      const identity = identities.get(subject);
      if (!identity) throw new Error('Missing synthetic identity');
      if (identity.status === 'closed' && status === 'active' && !allowClosedReactivation) return false;
      identities.set(subject, { ...identity, status });
      return true;
    },
    async createSyntheticSession(subject, context) {
      const identity = identities.get(subject);
      if (!identity || identity.status !== 'active') throw new Error('Identity is not active');
      const sessionToken = ('synthetic-session-' + randomUUID()).padEnd(48, 'x');
      sessions.set(sessionToken, {
        subject,
        tenantId: context.tenantId,
        authTime: new Date().toISOString(),
      });
      return { sessionToken };
    },
    async deleteSyntheticIdentity(subject) {
      deleteCalls += 1;
      identities.delete(subject);
      for (const [token, session] of sessions) {
        if (session.subject === subject) sessions.delete(token);
      }
      return cleanup;
    },
    async close() {
      closeCalls += 1;
    },
  };
  return {
    provider, harness, identities, sessions,
    get credentialAuthenticationCalls() { return credentialAuthenticationCalls; },
    get closeCalls() { return closeCalls; },
    get deleteCalls() { return deleteCalls; },
  };
}

test('positive delegated registration and lifecycle execute through the existing adapter', async () => {
  const f = fixture();
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: f.provider,
    harness: f.harness,
    tenantId: 'mdi-conformance-customer',
  });
  assert.equal(report.passed, true, JSON.stringify(report));
  assert.deepEqual(report.checks.map(check => check.id), [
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
  ]);
  assert.equal(f.credentialAuthenticationCalls, 0);
  assert.equal(f.identities.size, 0);
  assert.equal(f.sessions.size, 0);
  assert.equal(f.closeCalls, 0);
  assert.equal(JSON.stringify(report).includes('mdi-conformance-customer'), false);
});

test('failed synthetic cleanup prevents a passing report', async () => {
  const f = fixture({ cleanup: false });
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: f.provider,
    harness: f.harness,
    tenantId: 'mdi-conformance-customer',
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'synthetic-identity-cleanup').passed, false);
});

test('missing harness operations fail closed without invoking provider writes', async () => {
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: {},
    harness: {},
    tenantId: 'mdi-conformance-customer',
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.length, 12);
  assert.equal(report.checks.every(check => !check.passed), true);
});

test('non-reserved tenant cannot invoke the synthetic registration harness', async () => {
  const f = fixture();
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: f.provider,
    harness: f.harness,
    tenantId: 'production-tenant',
  });
  assert.equal(report.passed, false);
  assert.equal(f.identities.size, 0);
});


test('closed identity reactivation is rejected by the customer authority', async () => {
  const f = fixture({ allowClosedReactivation: true });
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: f.provider,
    harness: f.harness,
    tenantId: 'mdi-conformance-customer',
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'lifecycle-closed-reactivation-rejected').passed, false);
});


test('invalid non-synthetic subject is never passed to cleanup', async () => {
  const f = fixture({ subjectOverride: 'real-customer-user-123' });
  const report = await runDelegatedRegistrationLifecycleConformance({
    provider: f.provider,
    harness: f.harness,
    tenantId: 'mdi-conformance-customer',
  });
  assert.equal(report.passed, false);
  assert.equal(f.deleteCalls, 0);
  assert.equal(report.checks.find(check => check.id === 'synthetic-identity-cleanup').passed, false);
});
