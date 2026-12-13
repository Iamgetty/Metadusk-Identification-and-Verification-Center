import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, scrypt as scryptCallback } from 'node:crypto';
import { promisify } from 'node:util';
import {
  createCustomerDatabaseAuthenticationServices,
  validateCustomerDatabaseAuthenticationProvider,
  CUSTOMER_DATABASE_AUTH_CONTRACT_VERSION,
} from '../src/customer-database-authentication.mjs';
import { customerIdentityId } from '../src/customer-identity-provider.mjs';

const scrypt = promisify(scryptCallback);
async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return ['scrypt', '16384', '8', '1', salt.toString('hex'), Buffer.from(key).toString('hex')].join('$');
}
function fixture() {
  const password = 'customer-owned-password-123';
  const passwordHash = hashPassword(password);
  const identities = new Map([['user-1', {
    subject: 'user-1', email: 'person@example.com', displayName: 'Customer User', status: 'active',
  }]]);
  const sessions = new Map();
  const challenges = new Map();
  const provider = {
    contractVersion: CUSTOMER_DATABASE_AUTH_CONTRACT_VERSION,
    sessionTtlSeconds: 604800,
    async findCredentialByEmail(email, context) {
      assert.equal(context.tenantId, 'tenant-a');
      const identity = [...identities.values()].find(x => x.email === email);
      return identity ? { ...identity, passwordHash: await passwordHash, emailVerified: true, mfaEnabled: false } : null;
    },
    async createSession(input, context) {
      assert.equal(context.tenantId, 'tenant-a');
      const identity = identities.get(input.subject);
      if (!identity || identity.status !== 'active') return false;
      sessions.set(input.tokenHash, { subject: input.subject, expiresAt: input.expiresAt, authTime: input.authTime });
      return { authTime: input.authTime, expiresAt: input.expiresAt };
    },
    async createMfaLoginChallenge(input, context) {
      assert.equal(context.tenantId, 'tenant-a');
      const identity = identities.get(input.subject);
      const current = await this.findCredentialByEmail(identity?.email, context);
      if (!identity || identity.status !== 'active' || !current || current.passwordHash !== input.expectedPasswordHash || current.mfaEnabled !== true) return false;
      const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
      challenges.set(input.challengeTokenHash, { subject: input.subject, expiresAt, attempts: 0, consumed: false });
      return { expiresAt };
    },
    async completeMfaLogin(input, context) {
      assert.equal(context.tenantId, 'tenant-a');
      const challenge = challenges.get(input.challengeTokenHash);
      if (!challenge || challenge.consumed || Date.parse(challenge.expiresAt) <= Date.now() || challenge.attempts >= 5) return null;
      if (input.code !== '123456') {
        challenge.attempts += 1;
        return null;
      }
      const identity = identities.get(challenge.subject);
      if (!identity || identity.status !== 'active') return null;
      challenge.consumed = true;
      const authTime = new Date().toISOString();
      const expiresAt = input.requestedExpiresAt;
      sessions.set(input.sessionTokenHash, { subject: challenge.subject, expiresAt, authTime });
      return { subject: challenge.subject, authTime, expiresAt };
    },
    async verifySession(tokenHash, context) {
      assert.equal(context.tenantId, 'tenant-a');
      return sessions.get(tokenHash) ?? null;
    },
    async revokeSession(tokenHash, context) {
      assert.equal(context.tenantId, 'tenant-a');
      return sessions.delete(tokenHash);
    },
    async getIdentity(subject, context) {
      assert.equal(context.tenantId, 'tenant-a');
      return identities.get(subject) ?? null;
    },
    async healthCheck() { return true; },
  };
  return { provider, password, identities, sessions, challenges };
}

test('customer database authentication validates its versioned contract', () => {
  const { provider } = fixture();
  assert.equal(validateCustomerDatabaseAuthenticationProvider(provider).contractVersion, '1.0.0');
  assert.throws(() => validateCustomerDatabaseAuthenticationProvider({ ...provider, contractVersion: '0.9.0' }), /contractVersion/);
  assert.throws(() => validateCustomerDatabaseAuthenticationProvider({ ...provider, sessionTtlSeconds: 10 }), /sessionTtlSeconds/);
});

test('customer database authentication adapts frozen provider objects without mutating them', () => {
  const { provider } = fixture();
  const frozenProvider = Object.freeze(provider);
  const originalRevokeSession = Object.getOwnPropertyDescriptor(frozenProvider, 'revokeSession').value;
  const services = createCustomerDatabaseAuthenticationServices({ provider: frozenProvider, tenantId: 'tenant-a' });

  assert.equal(typeof services.authenticationService.login, 'function');
  assert.equal(Object.getOwnPropertyDescriptor(frozenProvider, 'revokeSession').value, originalRevokeSession);
});

test('Identity verifies customer-compatible scrypt hashes and stores only a token digest in customer storage', async () => {
  const { provider, password, sessions } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const login = await services.authenticationService.login({ email: 'PERSON@example.com', password });
  assert.equal(login.identity.id, customerIdentityId('tenant-a', 'user-1'));
  assert.equal(login.token.length, 43);
  assert.equal(sessions.size, 1);
  const stored = [...sessions.keys()][0];
  assert.match(stored, /^[0-9a-f]{64}$/);
  assert.equal(stored.includes(login.token), false);
  assert.equal(Object.hasOwn(login.identity, 'passwordHash'), false);
});

test('customer database session verification and revocation use the customer store', async () => {
  const { provider, password, sessions } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const login = await services.authenticationService.login({ email: 'person@example.com', password });
  const verified = await services.authenticationService.authenticate(login.token);
  assert.equal(verified.identity.id, login.identity.id);
  assert.equal(verified.authTime, login.authTime);
  assert.equal(await services.authenticationService.logout(login.token), true);
  assert.equal(await services.authenticationService.authenticate(login.token), null);
  assert.equal(sessions.size, 0);
});

test('unknown users and unsupported hashes run a dummy password verification', async () => {
  const { provider, password } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  await assert.rejects(services.authenticationService.login({ email: 'missing@example.com', password }), { code: 'INVALID_CREDENTIALS' });
  provider.findCredentialByEmail = async () => ({ subject: 'user-1', email: 'person@example.com', status: 'active', passwordHash: 'unsupported' });
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), { code: 'INVALID_CREDENTIALS' });
});

test('inactive and unverified accounts cannot obtain sessions', async () => {
  const { provider, password, identities, sessions } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  identities.get('user-1').status = 'suspended';
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), { code: 'INVALID_CREDENTIALS' });
  identities.get('user-1').status = 'active';
  provider.findCredentialByEmail = async () => ({
    subject: 'user-1', email: 'person@example.com', displayName: 'Customer User', status: 'active',
    passwordHash: await hashPassword(password), emailVerified: false, mfaEnabled: false,
  });
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), { code: 'EMAIL_VERIFICATION_REQUIRED' });
  assert.equal(sessions.size, 0);
});

test('accounts with enabled MFA receive a short-lived challenge and only obtain a session after second-factor verification', async () => {
  const { provider, password, sessions } = fixture();
  const originalLookup = provider.findCredentialByEmail;
  provider.findCredentialByEmail = async (...args) => ({ ...(await originalLookup(...args)), mfaEnabled: true });
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const firstFactor = await services.authenticationService.login({ email: 'person@example.com', password });
  assert.equal(firstFactor.requiresTwoFactor, true);
  assert.equal(typeof firstFactor.challengeToken, 'string');
  assert.equal(sessions.size, 0);
  await assert.rejects(
    services.authenticationService.completeMfaLogin({ challengeToken: firstFactor.challengeToken, code: '000000' }),
    { code: 'INVALID_MFA_CHALLENGE' },
  );
  assert.equal(sessions.size, 0);
  const completed = await services.authenticationService.completeMfaLogin({ challengeToken: firstFactor.challengeToken, code: '123456' });
  assert.equal(completed.identity.id, customerIdentityId('tenant-a', 'user-1'));
  assert.equal(sessions.size, 1);
  await assert.rejects(
    services.authenticationService.completeMfaLogin({ challengeToken: firstFactor.challengeToken, code: '123456' }),
    { code: 'INVALID_MFA_CHALLENGE' },
  );
  assert.equal(sessions.size, 1);
});

test('customer MFA login accepts the HTTP route response field used by the shared server', async () => {
  const { provider, password, sessions } = fixture();
  const originalLookup = provider.findCredentialByEmail;
  provider.findCredentialByEmail = async (...args) => ({ ...(await originalLookup(...args)), mfaEnabled: true });
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const firstFactor = await services.authenticationService.login({ email: 'person@example.com', password });
  const completed = await services.authenticationService.completeMfaLogin({
    challengeToken: firstFactor.challengeToken,
    method: 'totp',
    response: '123456',
  });
  assert.equal(completed.identity.id, customerIdentityId('tenant-a', 'user-1'));
  assert.equal(sessions.size, 1);
});

test('customer database MFA adapter rejects methods it does not implement', async () => {
  const { provider, password } = fixture();
  const originalLookup = provider.findCredentialByEmail;
  provider.findCredentialByEmail = async (...args) => ({ ...(await originalLookup(...args)), mfaEnabled: true });
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const firstFactor = await services.authenticationService.login({ email: 'person@example.com', password });
  await assert.rejects(
    services.authenticationService.completeMfaLogin({
      challengeToken: firstFactor.challengeToken,
      method: 'webauthn',
      response: { id: 'not-a-totp-code' },
    }),
    { code: 'INVALID_MFA_CHALLENGE' },
  );
});

test('database adapter must return explicit email-verification and MFA policy flags', async () => {
  const { provider, password } = fixture();
  provider.findCredentialByEmail = async () => ({
    subject: 'user-1', email: 'person@example.com', displayName: 'Customer User',
    status: 'active', passwordHash: await hashPassword(password),
  });
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), { code: 'INVALID_CUSTOMER_CREDENTIAL' });
});

test('tenant-scoped identity identifiers cannot be resolved by another tenant', async () => {
  const { provider, password } = fixture();
  const first = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const second = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-b' });
  const login = await first.authenticationService.login({ email: 'person@example.com', password });
  assert.equal(await second.identityService.getById(login.identity.id), null);
});


test('TradeMate lifecycle statuses map safely into the customer identity contract', async () => {
  const { provider, identities } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  const identityId = customerIdentityId('tenant-a', 'user-1');

  assert.equal((await services.identityService.getById(identityId)).status, 'active');
  identities.get('user-1').status = 'suspended';
  assert.equal((await services.identityService.getById(identityId)).status, 'suspended');
  identities.get('user-1').status = 'closed';
  assert.equal((await services.identityService.getById(identityId)).status, 'closed');
  identities.get('user-1').status = 'pending';
  assert.equal(await services.identityService.getById(identityId), null);
});

test('registration, profile changes and lifecycle remain customer-owned', async () => {
  const { provider } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  await assert.rejects(services.identityService.register({}), { code: 'IDENTITY_REGISTRATION_DELEGATED' });
  await assert.rejects(services.identityService.updateProfile('any', {}), { code: 'IDENTITY_PROFILE_DELEGATED' });
  await assert.rejects(services.identityService.setStatus('any', 'suspended'), { code: 'IDENTITY_LIFECYCLE_DELEGATED' });
});

test('database adapter failures are sanitized and readiness fails closed', async () => {
  const { provider, password } = fixture();
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  provider.findCredentialByEmail = async () => { throw new Error('private db connection string'); };
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), error =>
    error.code === 'CUSTOMER_DATABASE_AUTH_UNAVAILABLE' && !error.message.includes('private db'));
  provider.healthCheck = async () => false;
  assert.equal(await services.healthCheck(), false);
});

test('database sessions are not created if the customer record changes before session issuance', async () => {
  const { provider, password, sessions } = fixture();
  provider.createSession = async () => false;
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  await assert.rejects(services.authenticationService.login({ email: 'person@example.com', password }), { code: 'INVALID_CREDENTIALS' });
  assert.equal(sessions.size, 0);
});


test('customer database session metadata rejects normalized but impossible calendar dates', async () => {
  const { provider, password, sessions } = fixture();
  let revoked = false;
  provider.createSession = async input => ({
    authTime: '2026-02-31T12:00:00.000Z',
    expiresAt: input.expiresAt,
  });
  provider.revokeSession = async () => { revoked = true; return true; };
  const services = createCustomerDatabaseAuthenticationServices({ provider, tenantId: 'tenant-a' });
  await assert.rejects(
    services.authenticationService.login({ email: 'person@example.com', password }),
    { code: 'INVALID_CUSTOMER_SESSION' },
  );
  assert.equal(sessions.size, 0);
  assert.equal(revoked, true);
});
