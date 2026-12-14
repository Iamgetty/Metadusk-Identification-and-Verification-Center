import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createPostgresPool, PostgresIdentityRepository, PostgresSessionService, PostgresApplicationRegistry, PostgresOAuthStateStore } from '../src/postgres-persistence.mjs';
import { assertLeastPrivilegeRuntimeRole } from '../src/postgres-runtime-role.mjs';
import { migrate } from '../src/migrations.mjs';
import { createFirstPartyAccountSecurityService } from '../src/first-party-account-security.mjs';
import { createPostgresAccountSecurityRateLimiter } from '../src/postgres-account-security-rate-limiter.mjs';
import { hashPassword, verifyPassword } from '../src/passwords.mjs';

const databaseUrl = process.env.IDENTITY_ACCOUNT_SECURITY_TEST_DATABASE_URL ?? process.env.TEST_DATABASE_URL;

function totp(secret, at = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const bytes = [];
  for (const character of secret) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) throw new Error('Invalid base32 secret in test fixture.');
    value = (value << 5) | digit;
    bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
  const hmac = createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 15;
  const number = ((hmac[offset] & 127) << 24) | ((hmac[offset + 1] & 255) << 16) |
    ((hmac[offset + 2] & 255) << 8) | (hmac[offset + 3] & 255);
  return String(number % 1_000_000).padStart(6, '0');
}

test('first-party account security persists MFA, recovery, password reset and email verification in PostgreSQL',
  { skip: !databaseUrl ? 'Set TEST_DATABASE_URL to a dedicated disposable PostgreSQL test database.' : false },
  async () => {
    const parsed = new URL(databaseUrl);
    const databaseName = decodeURIComponent(parsed.pathname.replace(/^\//, ''));
    assert.match(databaseName, /(^|[_-])(test|testing)([_-]|$)/i,
      'Refusing to run integration migrations unless the database name clearly identifies a test database.');

    const pool = await createPostgresPool({ connectionString: databaseUrl, max: 3 });
    let identity;
    try {
      await migrate(pool);
      const identities = new PostgresIdentityRepository(pool);
      const sessions = new PostgresSessionService(pool, { ttlSeconds: 600 });
      const sessionsPeer = new PostgresSessionService(pool, { ttlSeconds: 600 });
      const oauthApplications = new PostgresApplicationRegistry(pool);
      const oauthState = new PostgresOAuthStateStore(pool);
      const oauthStatePeer = new PostgresOAuthStateStore(pool);
      const sent = { passwordReset: null, emailVerification: null };
      let clock = Date.now();
      const emailDelivery = {
        async sendPasswordReset(payload) { sent.passwordReset = payload; },
        async sendEmailVerification(payload) { sent.emailVerification = payload; },
        async healthCheck() { return true; },
      };
      const encryptionKey = randomBytes(32);
      const security = createFirstPartyAccountSecurityService({
        pool, identityRepository: identities, sessions, encryptionKey, emailDelivery, now: () => clock,
      });
      const securityPeer = createFirstPartyAccountSecurityService({
        pool, identityRepository: identities, sessions, encryptionKey, emailDelivery, now: () => clock,
      });

      identity = await identities.create({
        email: `account-security-${randomBytes(8).toString('hex')}@example.test`,
        displayName: 'Account Security Integration',
        passwordHash: await hashPassword('Initial integration password 2026!'),
      });

      // Enrollment persists encrypted authenticator material and one-time recovery digests.
      const enrollment = await security.beginMfaEnrollment(identity.id, 'totp');
      const secret = new URL(enrollment.provisioningUri).searchParams.get('secret');
      assert.ok(secret);
      const enrollmentCounter = Math.floor(clock / 30000);
      const enabled = await security.confirmMfaEnrollment(identity.id, enrollment.challengeId, totp(secret, clock));
      assert.equal(enabled.enabled, true);
      assert.equal(enabled.recoveryCodes.length, 10);
      assert.equal(await security.isMfaEnabled(identity.id), true);
      const credential = await pool.query(
        'SELECT secret_ciphertext,secret_nonce,secret_tag,enabled_at,last_used_counter FROM identity_mfa_credentials WHERE identity_id=$1',
        [identity.id],
      );
      assert.equal(credential.rows.length, 1);
      assert.ok(Buffer.isBuffer(credential.rows[0].secret_ciphertext));
      assert.ok(credential.rows[0].enabled_at);
      assert.equal(Number(credential.rows[0].last_used_counter), enrollmentCounter);

      // TOTP completes the MFA login challenge and only then creates a persisted session.
      clock = (Math.floor(clock / 30000) + 1) * 30000;
      const loginCode = totp(secret, clock);
      const loginChallenge = await security.createMfaLoginChallenge(identity.id);
      const loggedIn = await security.completeMfaLogin(loginChallenge.challengeToken, loginCode);
      assert.equal(loggedIn.identity.id, identity.id);
      assert.ok(await sessions.get(loggedIn.token));
      const replayLoginChallenge = await security.createMfaLoginChallenge(identity.id);
      assert.equal(await security.completeMfaLogin(replayLoginChallenge.challengeToken, loginCode), null,
        'the same TOTP time-step must not authorize a second session');

      // Independent service instances cannot both consume the same fresh TOTP counter.
      clock = (Math.floor(clock / 30000) + 1) * 30000;
      const concurrentTotp = totp(secret, clock);
      const concurrentTotpChallenges = await Promise.all([
        security.createMfaLoginChallenge(identity.id),
        securityPeer.createMfaLoginChallenge(identity.id),
      ]);
      const concurrentTotpResults = await Promise.all([
        security.completeMfaLogin(concurrentTotpChallenges[0].challengeToken, concurrentTotp),
        securityPeer.completeMfaLogin(concurrentTotpChallenges[1].challengeToken, concurrentTotp),
      ]);
      assert.equal(concurrentTotpResults.filter(Boolean).length, 1,
        'only one independent service instance may consume a TOTP counter');

      // A suspended identity cannot complete an outstanding MFA challenge.
      clock = (Math.floor(clock / 30000) + 1) * 30000;
      const suspendedChallenge = await security.createMfaLoginChallenge(identity.id);
      const resumedCode = totp(secret, clock);
      await pool.query("UPDATE identities SET status='suspended' WHERE id=$1", [identity.id]);
      assert.equal(await security.completeMfaLogin(suspendedChallenge.challengeToken, resumedCode), null);
      await pool.query("UPDATE identities SET status='active' WHERE id=$1", [identity.id]);
      const resumedLogin = await security.completeMfaLogin(suspendedChallenge.challengeToken, resumedCode);
      assert.equal(resumedLogin.identity.id, identity.id);

      // A recovery code is single-use and cannot be replayed on a fresh challenge.
      const recovery = enabled.recoveryCodes[0];
      const recoveryChallenges = await Promise.all([
        security.createMfaLoginChallenge(identity.id),
        securityPeer.createMfaLoginChallenge(identity.id),
      ]);
      const recoveryResults = await Promise.all([
        security.completeMfaLogin(recoveryChallenges[0].challengeToken, recovery),
        securityPeer.completeMfaLogin(recoveryChallenges[1].challengeToken, recovery),
      ]);
      assert.equal(recoveryResults.filter(Boolean).length, 1,
        'only one independent service instance may consume a recovery code');
      const replayChallenge = await security.createMfaLoginChallenge(identity.id);
      assert.equal(await security.completeMfaLogin(replayChallenge.challengeToken, recovery), null);

      // MFA removal requires a current valid TOTP and clears credential/recovery state.
      await assert.rejects(security.disableMfa(identity.id, 'totp', '000000'), { code: 'INVALID_MFA_RESPONSE' });
      await assert.rejects(security.disableMfa(identity.id, 'totp', resumedCode), { code: 'INVALID_MFA_RESPONSE' },
        'a TOTP already consumed for login cannot be replayed to disable MFA');
      const sessionBeforeMfaRemoval = await sessions.create(identity.id);
      clock = (Math.floor(clock / 30000) + 1) * 30000;
      assert.deepEqual(await security.disableMfa(identity.id, 'totp', totp(secret, clock)), { disabled: true });
      assert.equal(await sessions.get(sessionBeforeMfaRemoval.token), null, 'MFA removal must revoke existing sessions');
      assert.equal(await security.isMfaEnabled(identity.id), false);
      assert.equal((await pool.query('SELECT 1 FROM identity_recovery_codes WHERE identity_id=$1', [identity.id])).rowCount, 0);

      // Authenticated password changes require the current password and revoke all active sessions.
      const sessionBeforePasswordChange = await sessions.create(identity.id);
      await assert.rejects(security.changePassword(identity.id, 'Incorrect current password 2026!', 'Changed integration password 2026!'), { code: 'INVALID_CREDENTIALS' });
      await assert.rejects(security.changePassword(identity.id, 'Initial integration password 2026!', 'Initial integration password 2026!'), { code: 'PASSWORD_REUSE' });
      assert.deepEqual(await security.changePassword(identity.id, 'Initial integration password 2026!', 'Changed integration password 2026!'), { changed: true });
      assert.equal(await sessions.get(sessionBeforePasswordChange.token), null);
      const changedIdentity = await identities.findById(identity.id);
      assert.equal(await verifyPassword('Changed integration password 2026!', changedIdentity.passwordHash), true);
      assert.equal(await verifyPassword('Initial integration password 2026!', changedIdentity.passwordHash), false);

      const sessionsForGlobalRevocation = [await sessions.create(identity.id), await sessions.create(identity.id)];
      assert.deepEqual(await security.revokeAllSessions(identity.id), { revoked: 2 });
      for (const active of sessionsForGlobalRevocation) assert.equal(await sessions.get(active.token), null);

      // Email verification uses an opaque one-time token; its digest, not the token, is stored.
      await security.requestEmailVerification(identity.id);
      assert.ok(sent.emailVerification?.token);
      const verificationStored = await pool.query(
        "SELECT token_hash FROM identity_account_tokens WHERE identity_id=$1 AND purpose='email_verification'",
        [identity.id],
      );
      assert.equal(verificationStored.rowCount, 1);
      assert.equal(verificationStored.rows[0].token_hash.length, 32);
      assert.deepEqual(await security.completeEmailVerification(sent.emailVerification.token), { verified: true });
      assert.deepEqual(await security.completeEmailVerification(sent.emailVerification.token), { verified: false });
      assert.ok((await identities.findById(identity.id)).emailVerifiedAt);

      // Password reset consumes the token once, updates the hash and revokes existing sessions.
      const activeSession = await sessions.create(identity.id);
      const activeSessionPeer = await sessionsPeer.create(identity.id);
      await security.requestPasswordReset(identity.email);
      const firstResetToken = sent.passwordReset?.token;
      assert.ok(firstResetToken);
      await security.requestPasswordReset(identity.email);
      const latestResetToken = sent.passwordReset?.token;
      assert.ok(latestResetToken);
      assert.notEqual(latestResetToken, firstResetToken);
      const resetStored = await pool.query(
        "SELECT token_hash FROM identity_account_tokens WHERE identity_id=$1 AND purpose='password_reset' AND consumed_at IS NULL",
        [identity.id],
      );
      assert.equal(resetStored.rowCount, 2);
      assert.equal(resetStored.rows[0].token_hash.length, 32);
      // Two independent service instances race to consume one reset token. The row lock
      // must allow exactly one password change and invalidate sessions visible to peers.
      const resetResults = await Promise.all([
        security.completePasswordReset(firstResetToken, 'Replacement integration password 2026!'),
        securityPeer.completePasswordReset(firstResetToken, 'Concurrent replacement password 2026!'),
      ]);
      assert.equal(resetResults.filter(result => result.completed).length, 1,
        'a password-reset token must be consumed by only one concurrent instance');
      assert.equal(await sessionsPeer.get(activeSession.token), null);
      assert.equal(await sessions.get(activeSessionPeer.token), null);
      assert.deepEqual(await security.completePasswordReset(latestResetToken, 'Another replacement password 2026!'),
        { completed: false });
      const updated = await identities.findById(identity.id);
      const replacementAccepted = await verifyPassword('Replacement integration password 2026!', updated.passwordHash);
      const concurrentReplacementAccepted = await verifyPassword('Concurrent replacement password 2026!', updated.passwordHash);
      assert.equal(Number(replacementAccepted) + Number(concurrentReplacementAccepted), 1,
        'the final password must be exactly one of the successful concurrent reset candidates');

      // The built-in PostgreSQL OAuth store must preserve single-use refresh rotation
      // across independent instances. Concurrent reuse triggers family-wide revocation.
      const oauthApp = await oauthApplications.create({
        ownerIdentityId: identity.id,
        name: 'First-party refresh rotation integration',
        type: 'public',
        redirectUris: ['https://client.example.test/callback'],
        scopes: ['openid'],
      });
      const oauthClientId = oauthApp.application.clientId;
      await oauthState.saveConsent(identity.id, oauthClientId, ['openid', 'offline_access']);
      const refreshNow = Math.floor(clock / 1000);
      const refreshTokenHash = randomBytes(32);
      const refreshFamilyId = 'first-party-refresh-' + randomBytes(12).toString('hex');
      const refreshJti = 'first-party-access-' + randomBytes(12).toString('hex');
      await oauthState.createRefreshToken({
        tokenHash: refreshTokenHash,
        familyId: refreshFamilyId,
        identityId: identity.id,
        clientId: oauthClientId,
        scopes: ['openid', 'offline_access'],
        authTime: refreshNow,
        expiresAt: refreshNow + 3600,
        jti: refreshJti,
        accessExpiresAt: refreshNow + 600,
      });
      const rotatedHashes = [randomBytes(32), randomBytes(32)];
      const rotationResults = await Promise.all([
        oauthState.rotateRefreshToken({
          tokenHash: refreshTokenHash, newTokenHash: rotatedHashes[0],
          expiresAt: refreshNow + 3600, now: refreshNow, expectedClientId: oauthClientId,
          requestedScopes: null,
        }),
        oauthStatePeer.rotateRefreshToken({
          tokenHash: refreshTokenHash, newTokenHash: rotatedHashes[1],
          expiresAt: refreshNow + 3600, now: refreshNow, expectedClientId: oauthClientId,
          requestedScopes: null,
        }),
      ]);
      assert.equal(rotationResults.filter(result => result.status === 'rotated').length, 1,
        'only one instance may rotate the same refresh token');
      assert.equal(rotationResults.filter(result => result.status === 'replay').length, 1,
        'the competing refresh-token redemption must be detected as replay');
      const family = await pool.query('SELECT revoked_at FROM oauth_refresh_tokens WHERE family_id=$1', [refreshFamilyId]);
      assert.ok(family.rowCount >= 2);
      assert.ok(family.rows.every(row => row.revoked_at),
        'refresh-token replay must revoke the complete family, including the winning replacement');
      assert.equal(await oauthState.isTokenRevoked(refreshJti), true,
        'refresh-token replay must revoke access tokens issued by that family');
      const replayAfterFamilyRevocation = await oauthState.rotateRefreshToken({
        tokenHash: rotatedHashes[0], newTokenHash: randomBytes(32),
        expiresAt: refreshNow + 3600, now: refreshNow, expectedClientId: oauthClientId,
        requestedScopes: null,
      });
      assert.notEqual(replayAfterFamilyRevocation.status, 'rotated',
        'a replacement token must not survive family-wide replay revocation');
    } finally {
      if (identity?.id) {
        // Remove the synthetic OAuth client before its owner identity; the owner FK is restrictive.
        await pool.query('DELETE FROM applications WHERE owner_identity_id=$1', [identity.id]);
        await pool.query('DELETE FROM identities WHERE id=$1', [identity.id]);
      }
      await pool.end();
    }
  });



test('first-party customer PostgreSQL runtime role is non-owner and supports durable identity sessions', {
  skip: !databaseUrl ? 'Set TEST_DATABASE_URL to a dedicated disposable PostgreSQL test database.' : false,
}, async () => {
  const parsed = new URL(databaseUrl);
  const databaseName = decodeURIComponent(parsed.pathname.replace(/^\\//, ''));
  assert.match(databaseName, /(^|[_-])(test|testing)([_-]|$)/i,
    'Refusing to create a runtime role unless the database name clearly identifies a test database.');
  const admin = await createPostgresPool({ connectionString: databaseUrl, max: 3 });
  const role = 'dii_first_party_runtime_' + randomBytes(8).toString('hex');
  const password = randomBytes(24).toString('base64url');
  let runtime = null;
  let identityId = null;
  const quoteIdentifier = value => '"' + value.replace(/"/g, '""') + '"';
  try {
    await migrate(admin);
    await admin.query(`CREATE ROLE ${quoteIdentifier(role)} LOGIN PASSWORD '${password}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`);
    await admin.query(`GRANT CONNECT ON DATABASE ${quoteIdentifier(databaseName)} TO ${quoteIdentifier(role)}`);
    await admin.query(`GRANT USAGE ON SCHEMA public TO ${quoteIdentifier(role)}`);
    await admin.query(`GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO ${quoteIdentifier(role)}`);
    await admin.query(`GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO ${quoteIdentifier(role)}`);

    const runtimeUrl = new URL(databaseUrl);
    runtimeUrl.username = role;
    runtimeUrl.password = password;
    runtime = await createPostgresPool({ connectionString: runtimeUrl.href, max: 3 });
    assert.deepEqual(await assertLeastPrivilegeRuntimeRole(runtime), { roleName: role });

    const identities = new PostgresIdentityRepository(runtime);
    const identity = await identities.create({
      email: 'runtime-role-' + randomBytes(8).toString('hex') + '@example.test',
      displayName: 'Least Privilege Runtime',
      passwordHash: await hashPassword('Runtime role integration password 2026!'),
    });
    identityId = identity.id;
    const sessions = new PostgresSessionService(runtime, { ttlSeconds: 600 });
    const session = await sessions.create(identity.id);
    assert.equal((await sessions.get(session.token)).identityId, identity.id);
    assert.equal(await sessions.revoke(session.token), true);
    assert.equal(await sessions.get(session.token), null);

    await assert.rejects(
      runtime.query('CREATE TABLE public.dii_runtime_role_must_not_create (id integer)'),
      error => error.code === '42501',
    );
    await assert.rejects(
      runtime.query('ALTER TABLE identities ADD COLUMN dii_runtime_role_must_not_alter integer'),
      error => error.code === '42501',
    );
  } finally {
    if (runtime) await runtime.end();
    if (identityId) await admin.query('DELETE FROM identities WHERE id=$1', [identityId]);
    await admin.query(`DROP OWNED BY ${quoteIdentifier(role)}`).catch(() => {});
    await admin.query(`DROP ROLE IF EXISTS ${quoteIdentifier(role)}`).catch(() => {});
    await admin.end();
  }
});

test('distributed account-security limits are atomic and persisted in PostgreSQL', {
  skip: !databaseUrl ? 'Set IDENTITY_ACCOUNT_SECURITY_TEST_DATABASE_URL to a disposable PostgreSQL database.' : false,
}, async () => {
  const parsed = new URL(databaseUrl);
  const databaseName = decodeURIComponent(parsed.pathname.replace(/^\//, ''));
  assert.match(databaseName, /(^|[_-])(test|testing)([_-]|$)/i,
    'Refusing to run rate-limit integration tests outside a clearly named test database.');
  const pool = await createPostgresPool({ connectionString: databaseUrl, max: 3 });
  try {
    await migrate(pool);
    const rateLimitHmacKey = randomBytes(32);
    const tenantId = 'test-rate-limit-' + randomBytes(6).toString('hex');
    const limiter = await createPostgresAccountSecurityRateLimiter({
      pool,
      env: {
        IDENTITY_RATE_LIMIT_HMAC_KEY: rateLimitHmacKey.toString('base64url'),
        IDENTITY_RATE_LIMIT_TENANT_ID: tenantId,
      },
    });
    const subject = 'test-subject:' + randomBytes(12).toString('hex');
    const ipAddress = '192.0.2.77';
    const request = { action: 'password_reset_request', subject, requestContext: { ipAddress } };
    for (let i = 0; i < 5; i++) assert.equal(await limiter(request), true);
    assert.equal(await limiter(request), false);
    const key = createHmac('sha256', rateLimitHmacKey).update([tenantId, 'password_reset_request', 'subject', subject].join('\0')).digest();
    const stored = await pool.query(
      'SELECT attempts FROM identity_account_security_rate_limits WHERE bucket_key=$1',
      [key],
    );
    assert.equal(stored.rows[0]?.attempts, 6);
    assert.equal(await limiter.healthCheck(), true);
    await limiter.close();
  } finally {
    await pool.end();
  }
});
