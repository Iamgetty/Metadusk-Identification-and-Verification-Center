import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createCipheriv, createHash, createHmac } from 'node:crypto';
import { AuthenticationService } from '../src/authentication-service.mjs';
import { createFirstPartyAccountSecurityService } from '../src/first-party-account-security.mjs';
import { hashPassword } from '../src/passwords.mjs';

test('first-party MFA pauses password login before issuing a session', async () => {
  const passwordHash = await hashPassword('a sufficiently long test password');
  const record = { id: 'mdi_test_identity', email: 'person@example.com', displayName: 'Person', status: 'active', passwordHash };
  let sessionCreates = 0;
  const service = new AuthenticationService({
    identityRepository: { async findByEmail() { return record; }, async findById() { return record; } },
    identityService: { async getById() { return { id: record.id, email: record.email, status: 'active' }; } },
    sessions: { async create() { sessionCreates++; return { token: 'x'.repeat(43), expiresAt: new Date(Date.now()+3600000).toISOString() }; } },
    accountSecurityService: {
      async isMfaEnabled(id) { assert.equal(id, record.id); return true; },
      async createMfaLoginChallenge(id) { return { mfaRequired: true, challengeToken: 'c'.repeat(43), expiresIn: 300 }; },
      async completeMfaLogin(token, code) { assert.equal(token, 'c'.repeat(43)); assert.equal(code, '123456'); return { identity: record, token: 'x'.repeat(43), expiresAt: new Date(Date.now()+3600000).toISOString() }; },
    },
  });
  const result = await service.login({ email: record.email, password: 'a sufficiently long test password' });
  assert.equal(result.mfaRequired, true);
  assert.equal(sessionCreates, 0);
  const completed = await service.completeMfaLogin(result.challengeToken, '123456');
  assert.deepEqual(completed.identity, { id: record.id, email: record.email, status: 'active' });
});

test('invalid MFA login challenge does not issue a session', async () => {
  const service = new AuthenticationService({
    identityRepository: { async findByEmail() { return null; }, async findById() { return null; } },
    identityService: { async getById() { return null; } },
    sessions: { async create() { throw new Error('must not issue a session'); } },
    accountSecurityService: { async completeMfaLogin() { return null; } },
  });
  assert.equal(await service.completeMfaLogin('invalid', '000000'), null);
});


test('first-party account-security readiness fails closed when email delivery is unhealthy', async () => {
  const createService = healthCheck => createFirstPartyAccountSecurityService({
    pool: { async query() { return { rows: [] }; } },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      healthCheck,
    },
  });

  assert.equal(await createService(async () => true).healthCheck(), true);
  assert.equal(await createService(async () => false).healthCheck(), false);
  assert.equal(await createService(async () => undefined).healthCheck(), false);
  await assert.rejects(createService(async () => { throw new Error('provider unavailable'); }).healthCheck(), /provider unavailable/);
});


test('first-party MFA enrollment serializes identity state before replacing pending challenges', async () => {
  const calls = [];
  const client = {
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.includes('SELECT id,email_normalized FROM identities')) {
        return { rows: [{ id: 'mdi_test_identity', email_normalized: 'person@example.com' }], rowCount: 1 };
      }
      if (sql.includes('SELECT 1 FROM identity_mfa_credentials')) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 1 };
    },
    release() { calls.push({ sql: 'RELEASE' }); },
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  const enrollment = await service.beginMfaEnrollment('mdi_test_identity', 'totp');
  assert.equal(enrollment.method, 'totp');
  assert.match(enrollment.provisioningUri, /^otpauth:\/\/totp\//);
  assert.equal(calls[0].sql, 'BEGIN');
  assert.match(calls[1].sql, /FOR UPDATE/);
  assert.match(calls[2].sql, /identity_mfa_credentials/);
  assert.match(calls[3].sql, /DELETE FROM identity_mfa_enrollments/);
  assert.match(calls[4].sql, /INSERT INTO identity_mfa_enrollments/);
  assert.equal(calls[5].sql, 'COMMIT');
  assert.equal(calls.at(-1).sql, 'RELEASE');
});

function decodeBase32ForTotpTest(value) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let buffer = 0;
  const output = [];
  for (const character of value) {
    buffer = (buffer << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      output.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

function totpForEnrollmentTest(secret, timestamp) {
  const counter = Math.floor(timestamp / 30_000);
  const input = Buffer.alloc(8);
  input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', decodeBase32ForTotpTest(secret)).update(input).digest();
  const offset = digest[digest.length - 1] & 15;
  const value = ((digest[offset] & 127) << 24) |
    ((digest[offset + 1] & 255) << 16) |
    ((digest[offset + 2] & 255) << 8) |
    (digest[offset + 3] & 255);
  return { code: String(value % 1_000_000).padStart(6, '0'), counter };
}

test('MFA enrollment records its confirming TOTP counter to prevent immediate replay', async () => {
  const encryptionKey = randomBytes(32);
  const timestamp = Date.now();
  let enrollmentRow = null;
  let credentialInsert = null;
  const client = {
    async query(sql, values = []) {
      if (sql.includes('SELECT id,email_normalized FROM identities')) {
        return { rows: [{ id: 'mdi_test_identity', email_normalized: 'person@example.com' }], rowCount: 1 };
      }
      if (sql.includes('SELECT id FROM identities')) {
        return { rows: [{ id: 'mdi_test_identity' }], rowCount: 1 };
      }
      if (sql.includes('SELECT * FROM identity_mfa_enrollments')) {
        return { rows: enrollmentRow ? [enrollmentRow] : [], rowCount: enrollmentRow ? 1 : 0 };
      }
      if (sql.includes('SELECT 1 FROM identity_mfa_credentials')) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes('INSERT INTO identity_mfa_enrollments')) {
        enrollmentRow = {
          challenge_id: values[0],
          identity_id: values[1],
          secret_ciphertext: values[2],
          secret_nonce: values[3],
          secret_tag: values[4],
          expires_at: values[5],
        };
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO identity_mfa_credentials')) {
        credentialInsert = { sql, values };
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    },
    release() {},
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: {},
    sessions: {},
    encryptionKey,
    now: () => timestamp,
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });

  const enrollment = await service.beginMfaEnrollment('mdi_test_identity', 'totp');
  const secret = new URL(enrollment.provisioningUri).searchParams.get('secret');
  const { code, counter } = totpForEnrollmentTest(secret, timestamp);
  const result = await service.confirmMfaEnrollment(
    'mdi_test_identity',
    enrollment.challengeId,
    code,
  );

  assert.equal(result.enabled, true);
  assert.ok(credentialInsert);
  assert.match(credentialInsert.sql, /last_used_counter/);
  assert.equal(credentialInsert.values[4], counter);
});

test('email verification cannot activate a suspended identity', async () => {
  const calls = [];
  const client = {
    async query(sql) {
      calls.push(sql);
      if (sql.includes('SELECT t.identity_id')) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 0 };
    },
    release() {},
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  assert.deepEqual(await service.completeEmailVerification('v'.repeat(43)), { verified: false });
  assert.equal(calls.includes('COMMIT'), true);
  assert.equal(calls.some(sql => sql.startsWith('UPDATE identities')), false);
});


test('password reset rejects reusing the existing password before changing credentials', async () => {
  const previousPassword = 'a sufficiently long previous password';
  const previousPasswordHash = await hashPassword(previousPassword);
  const calls = [];
  const client = {
    async query(sql) {
      calls.push(sql);
      if (sql.includes('SELECT t.identity_id')) {
        return { rows: [{ identity_id: 'mdi_test_identity', password_hash: previousPasswordHash }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    },
    release() {},
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });

  await assert.rejects(
    service.completePasswordReset('r'.repeat(43), previousPassword),
    error => error.code === 'PASSWORD_REUSE' && error.status === 409,
  );
  assert.equal(calls.some(sql => sql.startsWith('UPDATE identities')), false);
  assert.equal(calls.at(-1), 'ROLLBACK');
});

test('password reset revokes refresh-token families as well as sessions and access tokens', async () => {
  const calls = [];
  const client = {
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.includes('SELECT t.identity_id')) return { rows: [{ identity_id: 'mdi_test_identity', password_hash: await hashPassword('an older distinct password') }], rowCount: 1 };
      if (sql.startsWith('UPDATE identities')) return { rows: [{ id: 'mdi_test_identity' }], rowCount: 1 };
      return { rows: [], rowCount: 1 };
    },
    release() {},
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  const result = await service.completePasswordReset('r'.repeat(43), 'a new sufficiently long password');
  assert.deepEqual(result, { completed: true });
  assert.equal(calls.some(({ sql }) => sql.includes('UPDATE oauth_refresh_tokens SET revoked_at')), true);
  assert.equal(calls.some(({ sql }) => sql.includes('INSERT INTO oauth_token_revocations')), true);
  assert.equal(calls.some(({ sql }) => sql.includes('UPDATE identity_sessions SET revoked_at')), true);
  assert.equal(calls.some(({ sql }) => sql.includes('DELETE FROM oauth_pending_consents WHERE identity_id=$1')), true);
  assert.equal(calls.some(({ sql }) => sql.includes('DELETE FROM oauth_authorization_codes WHERE identity_id=$1 AND redeemed_at IS NULL')), true);
});


test('first-party MFA recovery codes are hashed and atomically single-use across login challenges', async () => {
  const encryptionKey = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, nonce);
  const encrypted = Buffer.concat([cipher.update('ABCDEFGHIJKLMNOP'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const queries = [];
  let recoveryCodeUsed = false;
  let sessionsCreated = 0;
  const client = {
    async query(sql, values = []) {
      queries.push({ sql, values });
      if (sql.includes('SELECT c.identity_id,m.secret_ciphertext')) {
        return { rows: [{ identity_id: 'mdi_test_identity', secret_ciphertext: encrypted,
          secret_nonce: nonce, secret_tag: tag }], rowCount: 1 };
      }
      if (sql.includes('UPDATE identity_mfa_credentials SET last_used_counter')) return { rowCount: 0, rows: [] };
      if (sql.includes('UPDATE identity_recovery_codes SET used_at')) {
        if (recoveryCodeUsed) return { rowCount: 0, rows: [] };
        recoveryCodeUsed = true;
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 1, rows: [] };
    },
    release() {},
  };
  const service = createFirstPartyAccountSecurityService({
    pool: { connect: async () => client, query: async () => ({ rows: [] }) },
    identityRepository: { async findById() { return { id: 'mdi_test_identity' }; } },
    sessions: { async create() { sessionsCreated++; return { token: 's'.repeat(43) }; } },
    encryptionKey,
    now: () => 1_800_000_000_000,
    emailDelivery: {
      async sendPasswordReset() {}, async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  const recoveryCode = 'AAAA-BBBB-CCCC-DDDD';
  const first = await service.completeMfaLogin('a'.repeat(43), recoveryCode);
  const second = await service.completeMfaLogin('b'.repeat(43), recoveryCode);
  assert.equal(first.identity.id, 'mdi_test_identity');
  assert.equal(second, null);
  assert.equal(sessionsCreated, 1);
  const recoveryUse = queries.find(item => item.sql.includes('UPDATE identity_recovery_codes SET used_at'));
  assert.ok(recoveryUse);
  assert.deepEqual(recoveryUse.values[1], createHashForTest(recoveryCode));
  assert.equal(recoveryUse.values[1].toString('hex').includes(recoveryCode), false);
});

function createHashForTest(value) {
  return createHash('sha256').update(value.replace(/[^A-Z0-9]/g, '').toUpperCase(), 'utf8').digest();
}


test('authentication service forwards WebAuthn MFA proof and request context to the customer authority', async () => {
  const credential = { id: 'AQID', rawId: 'AQID', type: 'public-key',
    response: { clientDataJSON: 'AQID', authenticatorData: 'BAUG', signature: 'BwgJ' } };
  let received;
  const service = new AuthenticationService({
    identityRepository: {},
    identityService: { async getById(id) { return { id, status: 'active' }; } },
    sessions: {},
    accountSecurityService: {
      async completeMfaLogin(challengeToken, proof, method, requestContext) {
        received = { challengeToken, proof, method, requestContext };
        return { identity: { id: 'mdi_ext_dGVuYW50LWE.Y3VzdG9tZXItdXNlci0x' },
          token: 's'.repeat(43), expiresAt: new Date(Date.now()+60_000).toISOString() };
      },
    },
  });
  const context = { ipAddress: '192.0.2.20', userAgent: 'synthetic-test' };
  const result = await service.completeMfaLogin({
    challengeToken: 'c'.repeat(43), method: 'webauthn', response: credential,
  }, context);
  assert.equal(received.method, 'webauthn');
  assert.equal(received.challengeToken, 'c'.repeat(43));
  assert.equal(received.proof.response.signature, 'BwgJ');
  assert.deepEqual(received.requestContext, context);
  assert.equal(result.identity.status, 'active');
});

test('authentication service revokes an MFA session when the identity is inactive', async () => {
  let revoked = false;
  const service = new AuthenticationService({
    identityRepository: {},
    identityService: { async getById(id) { return { id, status: 'suspended' }; } },
    sessions: { async revoke(token) { revoked = token === 's'.repeat(43); return true; } },
    accountSecurityService: {
      async completeMfaLogin() {
        return { identity: { id: 'mdi_test_identity' }, token: 's'.repeat(43),
          expiresAt: new Date(Date.now()+60_000).toISOString() };
      },
    },
  });
  assert.equal(await service.completeMfaLogin({
    challengeToken: 'c'.repeat(43), method: 'totp', code: '123456',
  }), null);
  assert.equal(revoked, true);
});

test('first-party PostgreSQL account-security service exposes the versioned provider operations', () => {
  const service = createFirstPartyAccountSecurityService({
    pool: { async query() { return { rows: [] }; } },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  assert.equal(service.contractVersion, '1.0.0');
  for (const operation of [
    'healthCheck', 'changePassword', 'requestPasswordReset',
    'completePasswordReset', 'requestEmailVerification',
    'completeEmailVerification', 'isMfaEnabled', 'beginMfaEnrollment',
    'confirmMfaEnrollment', 'createMfaLoginChallenge', 'completeMfaLogin',
    'disableMfa', 'beginMfaDisable', 'revokeAllSessions', 'listSessions',
    'revokeSession', 'verifyCurrentMfa',
  ]) {
    assert.equal(typeof service[operation], 'function', operation);
  }
  assert.deepEqual(service.guarantees, {
    durableState: true,
    crossInstanceConsistency: true,
    atomicSingleUse: true,
    totpReplayProtection: true,
    recoveryCodeVerifierOnly: true,
    encryptedMfaSecretStorage: true,
    sessionRevocation: true,
    passwordResetInvalidatesSessions: true,
  });
  assert.equal(Object.isFrozen(service.guarantees), true);
});

