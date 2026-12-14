import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createTradeMatePostgresTlsOptions } from './trademate-postgres-tls.mjs';
import { Pool } from 'pg';

export const TRADEMATE_POSTGRES_RATE_LIMIT_ACTIONS = Object.freeze([
  'authentication_login',
  'authentication_mfa',
  'password_reset_request',
  'password_reset_complete',
  'email_verification_request',
  'email_verification_complete',
  'identity_registration',
  'session_list',
  'session_revoke',
  'mfa_enrollment_begin',
  'mfa_enrollment_confirm',
  'mfa_disable_challenge',
  'mfa_disable',
  'mfa_login',
  'password_change',
  'organisation_session_list',
  'organisation_session_revoke',
  'session_revoke_all',
  'account_deletion_request',
  'account_deletion_cancel',
]);

const ACTIONS = new Set(TRADEMATE_POSTGRES_RATE_LIMIT_ACTIONS);

function decodeHmacKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new TypeError('TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY must be a 32-byte base64url key.');
  }
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32 || key.toString('base64url') !== value) {
    key.fill(0);
    throw new TypeError('TradeMate Identity rate-limit HMAC key is invalid.');
  }
  return key;
}

export function customerRateLimitSubjectDigest(subject, requestContext = {}, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new TypeError('A 32-byte customer-owned rate-limit HMAC key is required.');
  const stableSubject = typeof subject === 'string' && subject.length > 0
    ? subject
    : typeof requestContext.ipAddress === 'string' && requestContext.ipAddress.length > 0
      ? 'ip:' + requestContext.ipAddress
      : null;
  if (!stableSubject || stableSubject.length > 1024) return null;
  return createHmac('sha256', key).update(stableSubject, 'utf8').digest('hex');
}

/**
 * TradeMate-owned PostgreSQL rate limiter. It stores only a one-way digest of
 * the supplied subject and delegates atomic counter updates to a narrow
 * SECURITY DEFINER function owned by the customer's migration role.
 */
export async function createAccountSecurityRateLimiter({ env = process.env, PoolClass = Pool } = {}) {
  const connectionString = env.TRADEMATE_IDENTITY_DATABASE_URL;
  const sslMode = env.TRADEMATE_IDENTITY_PGSSLMODE;
  const caPath = env.TRADEMATE_IDENTITY_PGSSLROOTCERT;
  const sslServername = env.TRADEMATE_IDENTITY_PGSSL_SERVERNAME;
  if (sslServername !== undefined && (typeof sslServername !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(sslServername))) {
    throw new TypeError('TRADEMATE_IDENTITY_PGSSL_SERVERNAME must be a DNS hostname.');
  }
  if (typeof connectionString !== 'string' || !connectionString.startsWith('postgres')) {
    throw new Error('TRADEMATE_IDENTITY_DATABASE_URL must be a PostgreSQL connection URL.');
  }
  if (sslMode !== 'verify-full' || typeof caPath !== 'string' || !caPath.startsWith('/')) {
    throw new Error('TradeMate Identity database access requires TLS verify-full and an absolute customer CA certificate path.');
  }

  const ca = await readFile(caPath, 'utf8');
  if (!ca.includes('-----BEGIN CERTIFICATE-----')) {
    throw new Error('TradeMate Identity database CA certificate is invalid.');
  }
  const hmacKey = decodeHmacKey(env.TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY);
  let pool;
  try {
    pool = new PoolClass({
      connectionString,
      ssl: createTradeMatePostgresTlsOptions({ ca, servername: sslServername }),
      max: 4,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 10000,
      allowExitOnIdle: true,
      application_name: 'metadusk-identity-rate-limiter',
      onConnect: async client => { await client.query('SET ROLE trademate_identity'); },
    });
  } catch (error) {
    hmacKey.fill(0);
    throw error;
  }
  // pg.Pool emits "error" for idle clients that lose their socket. Handle it
  // so a transient disconnect does not crash the identity process.
  pool.on?.('error', error => {
    const code = typeof error?.code === 'string' && /^[A-Z0-9_]{1,32}$/.test(error.code) ? error.code : 'UNKNOWN';
    process.stderr.write(JSON.stringify({ event: 'trademate_identity_rate_limiter_pool_error', code }) + '\n');
  });

  const limiter = async ({ action, subject, requestContext } = {}) => {
    if (!ACTIONS.has(action)) return false;
    const subjectHash = customerRateLimitSubjectDigest(subject, requestContext, hmacKey);
    if (!subjectHash) return false;
    const result = await pool.query(
      'SELECT trademate_private.consume_customer_identity_rate_limit($1, $2) AS allowed',
      [action, subjectHash],
    );
    return result.rowCount === 1 && result.rows[0].allowed === true;
  };

  limiter.healthCheck = async () => {
    const result = await pool.query(
      "SELECT to_regprocedure('trademate_private.consume_customer_identity_rate_limit(text,text)') IS NOT NULL AS available",
    );
    return result.rowCount === 1 && result.rows[0].available === true;
  };
  limiter.close = async () => { hmacKey.fill(0); await pool.end(); };
  return limiter;
}

export default createAccountSecurityRateLimiter;
