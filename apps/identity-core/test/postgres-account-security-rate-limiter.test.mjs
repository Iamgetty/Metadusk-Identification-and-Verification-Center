import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createPostgresAccountSecurityRateLimiter } from '../src/postgres-account-security-rate-limiter.mjs';

const hmacKey = Buffer.alloc(32, 7).toString('base64url');
const limiterEnv = { IDENTITY_RATE_LIMIT_HMAC_KEY: hmacKey, IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a' };

function mockPool() {
  const buckets = new Map();
  const pool = {
    async query() { return { rows: [{ '?column?': 1 }] }; },
    async connect() {
      const tx = new Map(buckets);
      return {
        async query(sql, params = []) {
          if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
            if (sql === 'COMMIT') { buckets.clear(); for (const [k,v] of tx) buckets.set(k,v); }
            return { rows: [] };
          }
          assert.match(sql, /identity_account_security_rate_limits/);
          const key = Buffer.from(params[0]).toString('hex');
          const started = new Date(params[1]).getTime();
          const previous = tx.get(key);
          const attempts = previous?.started === started ? previous.attempts + 1 : 1;
          tx.set(key, { started, attempts });
          return { rows: [{ attempts }] };
        },
        release() {},
      };
    },
  };
  return pool;
}

test('PostgreSQL account-security limiter applies subject and IP windows and fails closed on missing context', async () => {
  const pool = mockPool();
  let time = Date.UTC(2026, 0, 1, 0, 0, 0);
  const limiter = await createPostgresAccountSecurityRateLimiter({ pool, env: limiterEnv, now: () => time });
  const request = { action: 'password_reset_request', subject: 'email:hashed-user', requestContext: { ipAddress: '192.0.2.4' } };
  for (let i = 0; i < 5; i++) assert.equal(await limiter(request), true);
  assert.equal(await limiter(request), false);
  assert.equal(await limiter({ action: 'mfa_login', subject: null, requestContext: {} }), false);
  time += 16 * 60 * 1000;
  assert.equal(await limiter(request), true);
  assert.equal(await limiter.healthCheck(), true);
});

test('rate-limit keys are tenant-scoped HMAC digests and do not expose subjects in SQL parameters', async () => {
  const pool = mockPool();
  const limiter = await createPostgresAccountSecurityRateLimiter({ pool, env: limiterEnv });
  let observed;
  const original = pool.connect;
  pool.connect = async () => {
    const client = await original();
    const query = client.query;
    client.query = async (sql, params) => {
      if (params?.[0]) observed = Buffer.from(params[0]);
      return query(sql, params);
    };
    return client;
  };
  await limiter({ action: 'mfa_login', subject: 'sensitive-subject', requestContext: { ipAddress: '203.0.113.8' } });
  assert.equal(observed.length, 32);
  assert.equal(observed.toString().includes('sensitive-subject'), false);
  assert.equal(observed.equals(createHmac('sha256', Buffer.from(hmacKey, 'base64url')).update(['tenant-a', 'mfa_login', 'ip', '203.0.113.8'].join('\0')).digest()), true);
});


test('authenticated password changes have independent subject and IP rate-limit buckets',async()=>{
 const limiter=await createPostgresAccountSecurityRateLimiter({pool:mockPool(),env:limiterEnv,now:()=>Date.UTC(2026,0,1)});
 const request={action:'password_change',subject:'identity:mdi_test',requestContext:{ipAddress:'192.0.2.44'}};
 for(let attempt=0;attempt<5;attempt++)assert.equal(await limiter(request),true);
 assert.equal(await limiter(request),false);
 assert.equal(await limiter({action:'password_reset_request',subject:'identity:mdi_test',requestContext:{ipAddress:'192.0.2.44'}}),true,'password-change attempts must not consume password-reset buckets');
});

test('PostgreSQL rate limiter has a policy for every account-security HTTP action', async () => {
  const actions = [
    'identity_registration', 'authentication_login', 'password_reset_request',
    'password_reset_complete', 'email_verification_request', 'email_verification_complete',
    'account_deletion_cancel', 'account_deletion_request', 'session_list', 'session_revoke',
    'organisation_session_list', 'organisation_session_revoke', 'session_revoke_all',
    'password_change', 'mfa_login', 'mfa_enrollment_begin', 'mfa_enrollment_confirm',
    'mfa_disable_challenge', 'mfa_disable',
  ];
  const client = {
    async query() { return { rows: [{ attempts: 1 }] }; },
    release() {},
  };
  const pool = { connect: async () => client, query: async () => ({ rows: [{ ok: 1 }] }) };
  const limiter = await createPostgresAccountSecurityRateLimiter({ pool, env: limiterEnv, now: () => 1_800_000_000_000 });
  for (const action of actions) {
    assert.equal(await limiter({ action, subject: 'synthetic-subject', requestContext: { ipAddress: '127.0.0.1' } }), true, action);
  }
});


test('PostgreSQL rate limiter can connect directly to an optional customer-owned database', async () => {
  const pool = mockPool();
  let supplied;
  let ended = false;
  pool.end = async () => { ended = true; };
  const limiter = await createPostgresAccountSecurityRateLimiter({
    env: {
      ...limiterEnv,
      IDENTITY_RATE_LIMIT_POSTGRES_URL: 'postgresql://customer-db.example.test/identity',
    },
    poolFactory: async options => { supplied = options; return pool; },
  });
  assert.equal(supplied.connectionString, 'postgresql://customer-db.example.test/identity');
  assert.equal(await limiter.healthCheck(), true);
  assert.equal(await limiter({ action: 'mfa_login', subject: 'synthetic-subject', requestContext: { ipAddress: '192.0.2.9' } }), true);
  await limiter.close();
  assert.equal(ended, true);
});

test('PostgreSQL rate limiter requires tenant namespace and a protected HMAC key', async () => {
  await assert.rejects(createPostgresAccountSecurityRateLimiter({ pool: mockPool(), env: {} }), /TENANT_ID/);
  await assert.rejects(createPostgresAccountSecurityRateLimiter({
    pool: mockPool(),
    env: { IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a', IDENTITY_RATE_LIMIT_HMAC_KEY: 'not-a-key' },
  }), /32-byte base64url key/);
});
