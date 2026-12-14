import { createHmac } from 'node:crypto';
import { postgresTlsConfiguration } from './postgres-persistence.mjs';

const DEFAULT_POLICIES = Object.freeze({
  identity_registration: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  authentication_login: Object.freeze({ subject: { limit: 10, windowSeconds: 300 }, ip: { limit: 30, windowSeconds: 300 } }),
  email_verification_request: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  email_verification_complete: Object.freeze({ subject: { limit: 10, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  account_deletion_cancel: Object.freeze({ subject: { limit: 3, windowSeconds: 3600 }, ip: { limit: 10, windowSeconds: 3600 } }),
  account_deletion_request: Object.freeze({ subject: { limit: 3, windowSeconds: 86400 }, ip: { limit: 10, windowSeconds: 86400 } }),
  session_list: Object.freeze({ subject: { limit: 30, windowSeconds: 900 }, ip: { limit: 60, windowSeconds: 900 } }),
  session_revoke: Object.freeze({ subject: { limit: 30, windowSeconds: 900 }, ip: { limit: 60, windowSeconds: 900 } }),
  organisation_session_list: Object.freeze({ subject: { limit: 30, windowSeconds: 900 }, ip: { limit: 60, windowSeconds: 900 } }),
  organisation_session_revoke: Object.freeze({ subject: { limit: 10, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  mfa_enrollment_begin: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  mfa_enrollment_confirm: Object.freeze({ subject: { limit: 10, windowSeconds: 300 }, ip: { limit: 30, windowSeconds: 300 } }),
  mfa_disable_challenge: Object.freeze({ subject: { limit: 3, windowSeconds: 900 }, ip: { limit: 10, windowSeconds: 900 } }),
  mfa_disable: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 10, windowSeconds: 900 } }),
  password_reset_request: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  password_reset_complete: Object.freeze({ subject: { limit: 10, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  password_change: Object.freeze({ subject: { limit: 5, windowSeconds: 900 }, ip: { limit: 30, windowSeconds: 900 } }),
  session_revoke_all: Object.freeze({ subject: { limit: 3, windowSeconds: 900 }, ip: { limit: 10, windowSeconds: 900 } }),
  mfa_login: Object.freeze({ subject: { limit: 5, windowSeconds: 300 }, ip: { limit: 30, windowSeconds: 300 } }),
});
function decodeHmacKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new TypeError('IDENTITY_RATE_LIMIT_HMAC_KEY must be a 32-byte base64url key.');
  }
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32 || key.toString('base64url') !== value) {
    key.fill(0);
    throw new TypeError('Rate-limit HMAC key is invalid.');
  }
  return key;
}

export async function createPostgresAccountSecurityRateLimiter({
  pool, env = process.env, now = Date.now, policies = DEFAULT_POLICIES, poolFactory,
} = {}) {
  if (typeof now !== 'function') throw new TypeError('Rate-limiter clock must be a function.');
  const tenantId = env.IDENTITY_RATE_LIMIT_TENANT_ID;
  if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('IDENTITY_RATE_LIMIT_TENANT_ID is required for the PostgreSQL rate limiter.');
  }
  if (env.IDENTITY_CUSTOMER_TENANT_ID && env.IDENTITY_CUSTOMER_TENANT_ID !== tenantId) {
    throw new TypeError('Rate-limiter and identity tenant identifiers must match.');
  }
  const hmacKey = decodeHmacKey(env.IDENTITY_RATE_LIMIT_HMAC_KEY);
  let ownsPool = false;
  if (!pool) {
    const connectionString = env.IDENTITY_RATE_LIMIT_POSTGRES_URL;
    if (typeof connectionString !== 'string' || !connectionString) {
      hmacKey.fill(0);
      throw new TypeError('IDENTITY_RATE_LIMIT_POSTGRES_URL or an injected PostgreSQL pool is required.');
    }
    try {
      const ssl = postgresTlsConfiguration(connectionString, env);
      if (typeof poolFactory === 'function') {
        pool = await poolFactory({ connectionString, env, ssl });
      } else {
        const { Pool } = await import('pg');
        pool = new Pool({
          connectionString, max: 4, connectionTimeoutMillis: 5000, idleTimeoutMillis: 10000,
          ssl,
          application_name: 'metadusk-identity-rate-limiter',
        });
      }
      ownsPool = true;
    } catch (error) {
      hmacKey.fill(0);
      throw error;
    }
  }
  if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
    hmacKey.fill(0);
    throw new TypeError('A PostgreSQL pool is required for the distributed account-security rate limiter.');
  }

  const limiter = async ({ action, subject = null, requestContext = {} } = {}) => {
    const policy = policies[action];
    if (!policy) throw new TypeError('Unsupported account-security rate-limit action.');
    const ip = typeof requestContext.ipAddress === 'string' && requestContext.ipAddress.length <= 128
      ? requestContext.ipAddress : null;
    const keys = [];
    if (subject) keys.push({ scope: 'subject', value: String(subject), ...policy.subject });
    if (ip) keys.push({ scope: 'ip', value: ip, ...policy.ip });
    if (!keys.length) return false;

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      let allowed = true;
      for (const key of keys) {
        const windowMs = key.windowSeconds * 1000;
        const timestamp = now();
        if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new TypeError('Rate-limiter clock returned an invalid timestamp.');
        const windowStart = new Date(Math.floor(timestamp / windowMs) * windowMs);
        const expiresAt = new Date(windowStart.getTime() + windowMs * 2);
        const bucketKey = createHmac('sha256', hmacKey).update([tenantId, action, key.scope, key.value].join('\0'), 'utf8').digest();
        const result = await client.query(
          `INSERT INTO identity_account_security_rate_limits(bucket_key, window_started_at, attempts, expires_at)
           VALUES($1,$2,1,$3)
           ON CONFLICT(bucket_key) DO UPDATE SET
             window_started_at=EXCLUDED.window_started_at,
             attempts=CASE WHEN identity_account_security_rate_limits.window_started_at=EXCLUDED.window_started_at
               THEN identity_account_security_rate_limits.attempts+1 ELSE 1 END,
             expires_at=EXCLUDED.expires_at,
             updated_at=now()
           RETURNING attempts`,
          [bucketKey, windowStart, expiresAt],
        );
        if (result.rows[0].attempts > key.limit) allowed = false;
      }
      await client.query('COMMIT');
      return allowed;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  };
  limiter.healthCheck = async () => {
    const result = await pool.query('SELECT 1 FROM identity_account_security_rate_limits LIMIT 0');
    return Array.isArray(result.rows);
  };
  limiter.cleanupExpired = async ({ batchSize = 1000 } = {}) => {
    if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 5000) {
      throw new TypeError('Rate-limit cleanup batch size must be between 1 and 5000.');
    }
    const result = await pool.query(
      `WITH expired AS (
         SELECT ctid FROM identity_account_security_rate_limits
         WHERE expires_at <= now()
         ORDER BY expires_at
         FOR UPDATE SKIP LOCKED
         LIMIT $1
       )
       DELETE FROM identity_account_security_rate_limits AS target
       USING expired WHERE target.ctid = expired.ctid`,
      [batchSize],
    );
    return result.rowCount ?? 0;
  };
  limiter.close = async () => {
    hmacKey.fill(0);
    if (ownsPool) await pool.end?.();
  };
  return limiter;
}

export const createAccountSecurityRateLimiter = createPostgresAccountSecurityRateLimiter;
