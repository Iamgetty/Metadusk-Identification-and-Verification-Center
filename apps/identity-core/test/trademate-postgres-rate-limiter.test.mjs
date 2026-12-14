import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createAccountSecurityRateLimiter, customerRateLimitSubjectDigest, TRADEMATE_POSTGRES_RATE_LIMIT_ACTIONS } from '../src/trademate-postgres-rate-limiter.mjs';

test('TradeMate PostgreSQL adapter covers every HTTP account-security rate-limit action', async () => {
  const source = await readFile(new URL('../src/http-server.mjs', import.meta.url), 'utf8');
  const httpActions = [...source.matchAll(/limitAccountSecurity\(\s*'([^']+)'/g)].map(match => match[1]);
  const unsupported = [...new Set(httpActions)].filter(action => !TRADEMATE_POSTGRES_RATE_LIMIT_ACTIONS.includes(action));
  assert.deepEqual(unsupported, []);
});

test('customer limiter HMACs account subjects and uses IP only as fallback', () => {
  const key = Buffer.alloc(32, 7);
  const otherKey = Buffer.alloc(32, 8);
  const digest = customerRateLimitSubjectDigest('email:opaque-hash', {}, key);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.notEqual(digest, 'email:opaque-hash');
  assert.notEqual(digest, customerRateLimitSubjectDigest('email:opaque-hash', {}, otherKey));
  assert.equal(customerRateLimitSubjectDigest(null, { ipAddress: '192.0.2.1' }, key).length, 64);
  assert.equal(customerRateLimitSubjectDigest(null, {}, key), null);
  assert.equal(customerRateLimitSubjectDigest('x'.repeat(1025), {}, key), null);
  assert.throws(() => customerRateLimitSubjectDigest('email:abc'), /HMAC key is required/);
});

test('TradeMate limiter requires verified TLS and delegates atomic limits to the customer DB', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mdi-rate-limit-'));
  const caPath = join(directory, 'customer-ca.pem');
  await writeFile(caPath, '-----BEGIN CERTIFICATE-----\\nTEST\\n-----END CERTIFICATE-----\\n');
  let poolErrorHandler;
  class FakePool {
    constructor(options) { this.options = options; this.calls = []; FakePool.instance = this; }
    on(event, handler) { assert.equal(event, 'error'); poolErrorHandler = handler; }
    async query(sql, values) {
      this.calls.push({ sql, values });
      if (sql.includes('to_regprocedure')) return { rowCount: 1, rows: [{ available: true }] };
      return { rowCount: 1, rows: [{ allowed: true }] };
    }
    async end() { this.closed = true; }
  }
  try {
    const hmacKey = Buffer.alloc(32, 7).toString('base64url');
    await assert.rejects(
      createAccountSecurityRateLimiter({ env: { TRADEMATE_IDENTITY_DATABASE_URL: 'postgres://customer/db', TRADEMATE_IDENTITY_PGSSLMODE: 'require', TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY: hmacKey }, PoolClass: FakePool }),
      /TLS verify-full/,
    );
    await assert.rejects(createAccountSecurityRateLimiter({
      env: { TRADEMATE_IDENTITY_DATABASE_URL: 'postgres://customer/db', TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full', TRADEMATE_IDENTITY_PGSSLROOTCERT: caPath },
      PoolClass: FakePool,
    }), /TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY/);
    const limiter = await createAccountSecurityRateLimiter({
      env: {
        TRADEMATE_IDENTITY_DATABASE_URL: 'postgres://customer/db',
        TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
        TRADEMATE_IDENTITY_PGSSLROOTCERT: caPath,
        TRADEMATE_IDENTITY_PGSSL_SERVERNAME: 'trademate-db.example.test',
        TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY: hmacKey,
      },
      PoolClass: FakePool,
    });
    assert.equal(FakePool.instance.options.ssl.rejectUnauthorized, true);
    assert.equal(FakePool.instance.options.ssl.servername, 'trademate-db.example.test');
    assert.equal(typeof poolErrorHandler, 'function');
    let assumedRole = false;
    await FakePool.instance.options.onConnect({ query: async sql => { assumedRole = sql === 'SET ROLE trademate_identity'; } });
    assert.equal(assumedRole, true, 'each connection must explicitly assume the restricted NOINHERIT capability role');
    assert.equal(await limiter({ action: 'authentication_login', subject: 'email:abc' }), true);
    const supportedActions = [
      'authentication_mfa','password_reset_request','password_reset_complete','email_verification_request',
      'email_verification_complete','identity_registration','session_list','session_revoke','mfa_enrollment_begin',
      'mfa_enrollment_confirm','mfa_disable_challenge','mfa_disable','mfa_login','password_change',
      'organisation_session_list','organisation_session_revoke','session_revoke_all','account_deletion_request',
      'account_deletion_cancel',
    ];
    for (const action of supportedActions) assert.equal(await limiter({ action, subject: 'synthetic:subject' }), true, action);
    assert.equal(FakePool.instance.calls[0].values[0], 'authentication_login');
    assert.match(FakePool.instance.calls[0].values[1], /^[0-9a-f]{64}$/);
    assert.equal(await limiter({ action: 'unlisted_action', subject: 'x' }), false);
    assert.equal(FakePool.instance.calls.length, supportedActions.length + 1);
    assert.equal(await limiter.healthCheck(), true);
    await limiter.close();
    assert.equal(FakePool.instance.closed, true);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
