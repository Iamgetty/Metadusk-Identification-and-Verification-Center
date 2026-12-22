import test from 'node:test';
import assert from 'node:assert/strict';
import { runCustomerIdentityProviderConformance } from '../src/customer-identity-provider-conformance.mjs';

function providerFixture() {
  const identities = new Map([['conformance-user', {
    subject: 'conformance-user',
    email: 'conformance@example.test',
    displayName: 'Conformance User',
    status: 'active',
  }]]);
  const sessions = new Map();
  const provider = {
    contractVersion: '2.0.0',
    async authenticate(credentials, context) {
      if (!['mdi-conformance-tenant', 'mdi-conformance-sensitive'].includes(context?.tenantId)) throw new Error('wrong tenant context');
      if (credentials?.password !== 'test-only-password') return null;
      const sessionToken = 'customer-conformance-session'.padEnd(48, 'x');
      const authTime = new Date().toISOString();
      sessions.set(sessionToken, { subject: 'conformance-user', tenantId: context.tenantId, authTime });
      return { subject: 'conformance-user', sessionToken, authTime, expiresAt: new Date(Date.now() + 60_000).toISOString() };
    },
    async verifySession(token, context) {
      const session = sessions.get(token);
      const expiresAt = session?.expiresAt ?? new Date(Date.now() + 60_000).toISOString();
      return session && session.tenantId === context?.tenantId && Date.parse(expiresAt) > Date.now()
        ? { subject: session.subject, authTime: session.authTime, expiresAt }
        : null;
    },
    async createExpiredSession({ subject, context }) {
      const sessionToken = 'expired-conformance-session'.padEnd(48, 'x');
      sessions.set(sessionToken, {
        subject, tenantId: context.tenantId,
        authTime: new Date(Date.now() - 120_000).toISOString(),
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      });
      return { sessionToken };
    },
    async cleanupExpiredSession({ sessionToken }) {
      sessions.delete(sessionToken);
      return !sessions.has(sessionToken);
    },
    async revokeSession(token) {
      return sessions.delete(token);
    },
    async getIdentity(subject, context) {
      return ['mdi-conformance-tenant', 'mdi-conformance-sensitive'].includes(context?.tenantId) ? identities.get(subject) ?? null : null;
    },
    async updateProfile(subject, patch, context) {
      if (!['mdi-conformance-tenant', 'mdi-conformance-sensitive'].includes(context?.tenantId)) return null;
      const identity = identities.get(subject);
      if (!identity) return null;
      const updated = { ...identity, ...patch };
      identities.set(subject, updated);
      return updated;
    },
  };
  return { provider, sessions };
}

test('provider conformance runner verifies customer authentication, identity and revocation', async () => {
  const { provider, sessions } = providerFixture();
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, true, JSON.stringify(report.checks.filter(check => !check.passed)));
  assert.equal(report.contractVersion, '2.0.0');
  assert.deepEqual(report.checks.map(check => check.id), [
    'isolated-test-write-authorization',
    'provider-contract',
    'provider-health',
    'identity-registration-delegation',
    'credential-authentication',
    'invalid-credential-rejection',
    'session-verification',
    'session-tenant-isolation',
    'identity-lookup',
    'tenant-isolation',
    'invalid-session-rejection',
    'profile-update-and-restore',
    'expired-session-rejection',
    'expired-session-fixture-cleanup',
    'session-revocation',
    'revocation-enforcement',
  ]);
  assert.equal(sessions.size, 0);
  assert.equal(JSON.stringify(report).includes('test-only-password'), false);
  assert.equal(JSON.stringify(report).includes('customer-conformance-session'), false);
});

test('provider conformance runner treats healthCheck as optional', async () => {
  const { provider } = providerFixture();
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.checks.find(check => check.id === 'provider-health').passed, true);
});

test('provider conformance runner reports a failed optional health check without leaking details', async () => {
  const { provider } = providerFixture();
  provider.healthCheck = async () => { throw new Error('private database host and password'); };
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'provider-health').passed, false);
  assert.equal(JSON.stringify(report).includes('private database host'), false);
});

test('provider conformance runner rejects missing required methods safely', async () => {
  const report = await runCustomerIdentityProviderConformance({
    provider: {},
    tenantId: 'mdi-conformance-tenant',
    credentials: {},
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'provider-contract').passed, false);
  assert.equal(JSON.stringify(report).includes('credentials'), false);
});


test('provider conformance report omits tenant identifiers and profile data', async () => {
  const { provider } = providerFixture();
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-sensitive',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, true, JSON.stringify(report.checks.filter(check => !check.passed)));
  assert.equal('tenantId' in report, false);
  assert.equal(JSON.stringify(report).includes('mdi-conformance-sensitive'), false);
  assert.equal(JSON.stringify(report).includes('conformance-user'), false);
  assert.equal(JSON.stringify(report).includes('Conformance User'), false);
});

test('strict conformance mode fails when provider health check is absent', async () => {
  const { provider } = providerFixture();
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
    requireHealthCheck: true,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'provider-health').passed, false);
});


test('provider conformance detects providers that ignore tenant context', async () => {
  const { provider } = providerFixture();
  provider.getIdentity = async subject => ({
    subject,
    email: 'conformance@example.test',
    displayName: 'Conformance User',
    status: 'active',
  });
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks.find(check => check.id === 'tenant-isolation').passed, false);
});


test('provider conformance refuses writes outside reserved synthetic tenants', async () => {
  const { provider, sessions } = providerFixture();
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'tenant-production-like',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.passed, false);
  assert.equal(report.checks[0].id, 'isolated-test-write-authorization');
  assert.equal(sessions.size, 0);
});

test('provider conformance detects session verification that ignores tenant context', async () => {
  const { provider, sessions } = providerFixture();
  provider.verifySession = async token => {
    const session = sessions.get(token);
    return session
      ? { subject: session.subject, authTime: session.authTime, expiresAt: new Date(Date.now() + 60_000).toISOString() }
      : null;
  };
  const report = await runCustomerIdentityProviderConformance({
    provider,
    tenantId: 'mdi-conformance-tenant',
    credentials: { password: 'test-only-password' },
    invalidCredentials: { password: 'wrong-test-only-password' },
    expectedSubject: 'conformance-user',
    allowTestWrites: true,
  });
  assert.equal(report.checks.find(check => check.id === 'session-tenant-isolation').passed, false);
  assert.equal(report.passed, false);
});
