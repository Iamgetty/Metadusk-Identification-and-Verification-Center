import { createHash, randomBytes, scryptSync } from 'node:crypto';
import { Pool } from 'pg';

const DB_NAME = 'trademate_test';
const RESERVED_TENANT = /^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SESSION = /^[A-Za-z0-9._~-]{40,128}$/;
const digest = value => createHash('sha256').update(value, 'utf8').digest('hex');
const passwordHash = () => {
  const password = randomBytes(48);
  const salt = randomBytes(16);
  try {
    const derived = scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    try {
      return 'scrypt$16384$8$1$' + salt.toString('hex') + '$' + derived.toString('hex');
    } finally {
      derived.fill(0);
    }
  } finally {
    password.fill(0);
    salt.fill(0);
  }
};

function parseLocalTestUrl(value, expectedUser) {
  if (typeof value !== 'string' || value.length > 4096) throw new Error('A local disposable TradeMate test database URL is required.');
  const url = new URL(value);
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!['localhost', '127.0.0.1', '::1'].includes(host) ||
      database !== DB_NAME ||
      decodeURIComponent(url.username) !== expectedUser ||
      url.searchParams.has('sslmode') ||
      url.searchParams.has('options')) {
    throw new Error('TradeMate conformance connections must use the expected local test database and least-privilege role.');
  }
  return { url: url.toString(), host, database };
}

function assertTenant(tenantId, context, expectedTenant) {
  if (tenantId !== expectedTenant || context?.tenantId !== expectedTenant ||
      !RESERVED_TENANT.test(expectedTenant)) {
    throw new Error('Synthetic tenant binding failed.');
  }
}

async function connectRole(pool, role = null) {
  const client = await pool.connect();
  try {
    if (role) {
      await client.query('SET ROLE ' + role);
      const identity = await client.query('SELECT session_user, current_user, current_database()');
      if (identity.rows[0]?.session_user !== 'trademate_identity_login' ||
          identity.rows[0]?.current_user !== 'trademate_identity' ||
          identity.rows[0]?.current_database !== DB_NAME) {
        throw new Error('TradeMate Identity connection did not assume its reviewed restricted role.');
      }
    }
    return client;
  } catch (error) {
    client.release();
    throw error;
  }
}

export async function createDiiDelegatedAuthorityConformanceHarness({ tenantId, config }) {
  if (process.env.NODE_ENV !== 'test' ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true' ||
      !RESERVED_TENANT.test(tenantId ?? '') ||
      !config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('TradeMate harness is restricted to explicitly approved local test execution.');
  }
  const allowedKeys = new Set(['adminDatabaseUrl', 'appDatabaseUrl', 'identityDatabaseUrl']);
  if (Object.keys(config).some(key => !allowedKeys.has(key)) ||
      [...allowedKeys].some(key => typeof config[key] !== 'string')) {
    throw new Error('TradeMate harness configuration is incomplete or contains unsupported fields.');
  }

  const adminTarget = parseLocalTestUrl(config.adminDatabaseUrl, 'postgres');
  const appTarget = parseLocalTestUrl(config.appDatabaseUrl, 'trademate_app');
  const identityTarget = parseLocalTestUrl(config.identityDatabaseUrl, 'trademate_identity_login');
  if ([adminTarget, appTarget, identityTarget].some(target =>
    target.host !== adminTarget.host || target.database !== adminTarget.database)) {
    throw new Error('All TradeMate conformance roles must target the same disposable local database.');
  }

  const adminPool = new Pool({ connectionString: adminTarget.url, max: 1, connectionTimeoutMillis: 5000 });
  const appPool = new Pool({ connectionString: appTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const identityPool = new Pool({ connectionString: identityTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const fixtures = new Map();
  let closed = false;

  try {
    const [adminCheck, appCheck, identityCheck] = await Promise.all([
      adminPool.query('SELECT session_user, current_user, current_database(), rolsuper FROM pg_roles WHERE rolname = current_user'),
      appPool.query('SELECT session_user, current_user, current_database()'),
      (async () => {
        const client = await connectRole(identityPool, 'trademate_identity');
        try { return await client.query('SELECT session_user, current_user, current_database()'); }
        finally { client.release(); }
      })(),
    ]);
    if (adminCheck.rows[0]?.session_user !== 'postgres' ||
        adminCheck.rows[0]?.current_user !== 'postgres' ||
        adminCheck.rows[0]?.current_database !== DB_NAME ||
        adminCheck.rows[0]?.rolsuper !== true ||
        appCheck.rows[0]?.session_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_database !== DB_NAME ||
        identityCheck.rows[0]?.session_user !== 'trademate_identity_login' ||
        identityCheck.rows[0]?.current_user !== 'trademate_identity' ||
        identityCheck.rows[0]?.current_database !== DB_NAME) {
      throw new Error('TradeMate test connections did not resolve to the required database roles.');
    }
  } catch (error) {
    await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    const sqlState = typeof error?.code === 'string' && /^[A-Z0-9]+$/.test(error.code)
      ? error.code
      : 'UNKNOWN';
    throw Object.assign(new Error('TradeMate local test database role preflight failed.'), {
      code: 'TRADEMATE_ROLE_PREFLIGHT_' + sqlState,
    });
  }

  async function withIdentity(operation) {
    const client = await connectRole(identityPool, 'trademate_identity');
    try { return await operation(client); }
    finally { client.release(); }
  }

  async function finalizeSyntheticDeletion(subject, fixture) {
    const existing = await adminPool.query('SELECT status FROM public.users WHERE id = $1', [subject]);
    if (!existing.rowCount) return false;
    if (existing.rows[0].status !== 'closed') {
      if (!fixture.cancellationTokenHash) return false;
      const accelerated = await adminPool.query(
        "UPDATE public.user_deletion_requests SET scheduled_for = now() - interval '1 minute' WHERE user_id = $1 AND cancellation_token_hash = $2 AND cancelled_at IS NULL",
        [subject, fixture.cancellationTokenHash],
      );
      if (accelerated.rowCount !== 1) return false;

      const client = await adminPool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SET LOCAL ROLE trademate_worker');
      const locked = await client.query(
        `SELECT u.id
           FROM public.users u
           JOIN public.user_deletion_requests d ON d.user_id = u.id
          WHERE u.id = $1
            AND u.status = 'deletion_pending'
            AND d.cancelled_at IS NULL
            AND d.scheduled_for <= now()
          FOR UPDATE OF u, d SKIP LOCKED`,
        [subject],
      );
      if (locked.rowCount !== 1) throw new Error('Synthetic deletion request was not due.');
      await client.query('DELETE FROM public.user_sessions WHERE user_id = $1', [subject]);
      await client.query('DELETE FROM public.user_credentials WHERE user_id = $1', [subject]);
      await client.query('DELETE FROM public.user_preferences WHERE user_id = $1', [subject]);
      await client.query('DELETE FROM public.user_notifications WHERE user_id = $1', [subject]);
      await client.query(
        "UPDATE public.support_ticket_messages SET sender_user_id = NULL, sender_type = CASE WHEN sender_type = 'user' THEN 'system' ELSE sender_type END WHERE sender_user_id = $1",
        [subject],
      );
      await client.query('UPDATE public.marketplace_contracts SET accepted_by_user_id = NULL WHERE accepted_by_user_id = $1', [subject]);
      await client.query(
        `UPDATE public.users
            SET email = 'deleted+' || id::text || '@deleted.invalid',
                phone_e164 = NULL,
                display_name = 'Deleted user ' || left(id::text, 8),
                preferred_locale = 'en',
                country_code = NULL,
                time_zone = NULL,
                status = 'closed',
                updated_at = now()
          WHERE id = $1 AND status = 'deletion_pending'`,
        [subject],
      );
      await client.query(
        'UPDATE public.user_deletion_requests SET cancellation_token_hash = NULL WHERE user_id = $1',
        [subject],
      );
      await client.query(
        `INSERT INTO public.audit_events
           (actor_user_id, event_type, entity_type, entity_id, metadata)
         VALUES (NULL, 'account.deletion_processed', 'user', $1,
                 '{"method":"anonymised","preserved_commercial_records":true}'::jsonb)`,
        [subject],
      );
        await client.query('COMMIT');
      } catch {
        await client.query('ROLLBACK').catch(() => undefined);
        return false;
      } finally {
        client.release();
      }
    }

    // The production deletion worker intentionally preserves the anonymised
    // user row and immutable audit history. Scrub remaining one-time verifier
    // records for this disposable CI fixture without mutating audit_events.
    await adminPool.query('DELETE FROM public.email_verification_codes WHERE user_id = $1', [subject]);
    await adminPool.query('DELETE FROM public.password_reset_tokens WHERE user_id = $1', [subject]);
    await adminPool.query('DELETE FROM public.auth_login_challenges WHERE user_id = $1', [subject]);
    await adminPool.query('DELETE FROM public.user_auth_security WHERE user_id = $1', [subject]);

    const state = await adminPool.query(
      `SELECT u.status, u.email, u.display_name,
              (SELECT count(*)::int FROM public.user_sessions WHERE user_id = u.id) AS sessions,
              (SELECT count(*)::int FROM public.user_credentials WHERE user_id = u.id) AS credentials,
              (SELECT count(*)::int FROM public.user_preferences WHERE user_id = u.id) AS preferences,
              (SELECT count(*)::int FROM public.user_notifications WHERE user_id = u.id) AS notifications,
              (SELECT count(*)::int FROM public.email_verification_codes WHERE user_id = u.id) AS verification_codes,
              (SELECT count(*)::int FROM public.password_reset_tokens WHERE user_id = u.id) AS reset_tokens,
              (SELECT count(*)::int FROM public.auth_login_challenges WHERE user_id = u.id) AS login_challenges,
              (SELECT count(*)::int FROM public.user_auth_security WHERE user_id = u.id) AS auth_security,
              (SELECT cancellation_token_hash IS NULL FROM public.user_deletion_requests WHERE user_id = u.id) AS cancellation_hash_cleared
         FROM public.users u
        WHERE u.id = $1`,
      [subject],
    );
    const row = state.rows[0];
    const clean = Boolean(row) &&
      row.status === 'closed' &&
      row.email === `deleted+${subject}@deleted.invalid` &&
      row.display_name === `Deleted user ${subject.slice(0, 8)}` &&
      ['sessions', 'credentials', 'preferences', 'notifications', 'verification_codes', 'reset_tokens', 'login_challenges', 'auth_security']
        .every(key => Number(row[key]) === 0) &&
      row.cancellation_hash_cleared === true;
    if (!clean) return false;
    fixture.status = 'closed';
    fixture.initialSessionToken = null;
    fixture.lastSessionToken = null;
    fixture.cancellationTokenHash = null;
    return true;
  }

  const provider = Object.freeze({
    contractVersion: '2.0.0',
    async authenticate() { return null; },
    async verifySession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, auth_time, expires_at FROM trademate_private.resolve_customer_identity_session($1)',
        [digest(sessionToken)],
      ));
      if (!result.rowCount) return null;
      return {
        subject: result.rows[0].subject,
        authTime: new Date(result.rows[0].auth_time).toISOString(),
        expiresAt: new Date(result.rows[0].expires_at).toISOString(),
      };
    },
    async revokeSession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return false;
      const result = await withIdentity(client => client.query(
        'SELECT logged_out_user_id FROM trademate_private.logout_presented_session($1)',
        [digest(sessionToken)],
      ));
      return result.rowCount === 1;
    },
    async getIdentity(subject, context) {
      if (closed || context?.tenantId !== tenantId || typeof subject !== 'string' || !UUID.test(subject)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, email, display_name, account_status FROM trademate_private.resolve_customer_identity($1::uuid)',
        [subject],
      ));
      if (!result.rowCount) return null;
      const row = result.rows[0];
      const status = row.account_status === 'deletion_pending' ? 'suspended' : row.account_status;
      if (!['active', 'suspended', 'closed'].includes(status)) return null;
      return { subject: row.subject, email: row.email, displayName: row.display_name, status };
    },
    async updateProfile() {
      throw Object.assign(new Error('Profile updates are outside this conformance harness.'), { code: 'CAPABILITY_NOT_CONFIGURED' });
    },
    async healthCheck(context) {
      if (closed || context?.tenantId !== tenantId) return false;
      const result = await withIdentity(client => client.query('SELECT 1 AS healthy'));
      return result.rows[0]?.healthy === 1;
    },
  });

  const harness = {
    provider,
    async createSyntheticIdentity(input, context) {
      assertTenant(tenantId, context, tenantId);
      if (closed || !input || input.email !== `dii-${context.runId}@conformance.example.test` ||
          typeof input.displayName !== 'string' || input.displayName !== 'DII Synthetic Lifecycle') {
        throw new Error('Synthetic identity fixture is invalid.');
      }
      const hash = passwordHash();
      const verificationHash = digest(randomBytes(32).toString('base64url'));
      const initialSessionToken = randomBytes(32).toString('base64url');
      const initialSessionHash = digest(initialSessionToken);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
      const client = await appPool.connect();
      try {
        await client.query('BEGIN');
        const registered = await client.query(
          'SELECT trademate_private.register_password_account($1, $2, $3, $4) AS user_id',
          [input.email, input.displayName, hash, verificationHash],
        );
        const userId = registered.rows[0]?.user_id;
        if (typeof userId !== 'string' || !UUID.test(userId)) throw new Error('TradeMate registration did not create a synthetic user.');
        const verified = await client.query(
          'SELECT verified_user_id::text AS user_id FROM trademate_private.complete_email_verification($1, $2, $3, $4, $5, $6)',
          [input.email, verificationHash, initialSessionHash, expiresAt, '127.0.0.1', 'dii-synthetic-conformance'],
        );
        if (verified.rowCount !== 1 || verified.rows[0].user_id !== userId) {
          throw new Error('TradeMate synthetic email verification did not activate the new account.');
        }
        await client.query('COMMIT');
        fixtures.set(userId, {
          passwordHash: hash,
          initialSessionToken,
          lastSessionToken: initialSessionToken,
          cancellationTokenHash: null,
          status: 'active',
        });
        return { subject: userId };
      } catch {
        await client.query('ROLLBACK').catch(() => undefined);
        throw new Error('TradeMate synthetic registration failed; inspect the isolated test database logs.');
      } finally {
        client.release();
      }
    },
    async createSyntheticSession(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || fixture.status !== 'active') throw new Error('Synthetic TradeMate identity is not active.');
      if (fixture.initialSessionToken) {
        const token = fixture.initialSessionToken;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = token;
        return { sessionToken: token };
      }
      const sessionToken = randomBytes(32).toString('base64url');
      const result = await withIdentity(client => client.query(
        'SELECT trademate_private.issue_customer_identity_password_login_session($1::uuid, $2, $3, $4, $5, $6) AS session_id',
        [subject, fixture.passwordHash, digest(sessionToken), new Date(Date.now() + 60 * 60 * 1000).toISOString(), '127.0.0.1', 'dii-synthetic-conformance'],
      ));
      if (!result.rows[0]?.session_id) throw new Error('TradeMate refused to issue a fresh synthetic session.');
      fixture.lastSessionToken = sessionToken;
      return { sessionToken };
    },
    async setSyntheticIdentityStatus(subject, status, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || !UUID.test(subject)) throw new Error('Synthetic TradeMate identity is not registered in this harness.');
      if (status === 'suspended' && fixture.status === 'active') {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const result = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (result.rowCount !== 1) return false;
        fixture.cancellationTokenHash = cancellationTokenHash;
        fixture.status = 'suspended';
        return true;
      }
      if (status === 'active' && fixture.status === 'suspended' && fixture.cancellationTokenHash) {
        const result = await appPool.query(
          'SELECT restored_user_id::text AS user_id FROM trademate_private.complete_account_deletion_cancellation($1)',
          [fixture.cancellationTokenHash],
        );
        if (result.rowCount !== 1 || result.rows[0].user_id !== subject) return false;
        fixture.cancellationTokenHash = null;
        fixture.status = 'active';
        return true;
      }
      if (status === 'closed' && fixture.status === 'active' && fixture.lastSessionToken) {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const requested = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (requested.rowCount !== 1) return false;
        fixture.cancellationTokenHash = cancellationTokenHash;
        fixture.status = 'suspended';
        // The 30-day grace period is shortened only for this synthetic row in
        // the disposable local test database; the real worker role finalizes it.
        return finalizeSyntheticDeletion(subject, fixture);
      }
      return false;
    },
    async deleteSyntheticIdentity(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture) return false;
      let fallbackUsed = false;
      try {
        if (fixture.status !== 'closed') {
          if (fixture.status === 'active' && fixture.lastSessionToken) {
            const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
            const requested = await appPool.query(
              'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
              [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
            );
            if (requested.rowCount === 1) {
              fixture.cancellationTokenHash = cancellationTokenHash;
              fixture.status = 'suspended';
            } else {
              fallbackUsed = true;
            }
          } else if (fixture.status === 'active') {
            fallbackUsed = true;
          }
          if (fallbackUsed) {
            const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
            await adminPool.query(
              "UPDATE public.users SET status = 'deletion_pending', updated_at = now() WHERE id = $1 AND status IN ('pending', 'active', 'suspended')",
              [subject],
            );
            await adminPool.query(
              `INSERT INTO public.user_deletion_requests (user_id, cancellation_token_hash, requested_at, scheduled_for)
               VALUES ($1, $2, now(), now() - interval '1 minute')
               ON CONFLICT (user_id) DO UPDATE
                 SET cancellation_token_hash = EXCLUDED.cancellation_token_hash,
                     requested_at = EXCLUDED.requested_at,
                     scheduled_for = EXCLUDED.scheduled_for,
                     cancelled_at = NULL`,
              [subject, cancellationTokenHash],
            );
            fixture.cancellationTokenHash = cancellationTokenHash;
            fixture.status = 'suspended';
          }
          if (fixture.status !== 'suspended' || !(await finalizeSyntheticDeletion(subject, fixture))) return false;
        } else {
          const check = await adminPool.query(
            "SELECT 1 FROM public.users WHERE id = $1 AND status = 'closed' AND email = 'deleted+' || id::text || '@deleted.invalid'",
            [subject],
          );
          if (check.rowCount !== 1) return false;
        }
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
        fixtures.delete(subject);
        return !fallbackUsed;
      } catch {
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
        fixtures.delete(subject);
        return false;
      }
    },
    async close() {
      if (closed) return;
      closed = true;
      for (const fixture of fixtures.values()) {
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
      }
      fixtures.clear();
      await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    },
  };

  return harness;
}
 + salt.toString('hex') + '
  } finally {
    password.fill(0);
    salt.fill(0);
  }
};

function parseLocalTestUrl(value, expectedUser) {
  if (typeof value !== 'string' || value.length > 4096) throw new Error('A local disposable TradeMate test database URL is required.');
  const url = new URL(value);
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!['localhost', '127.0.0.1', '::1'].includes(host) ||
      database !== DB_NAME ||
      decodeURIComponent(url.username) !== expectedUser ||
      url.searchParams.has('sslmode') ||
      url.searchParams.has('options')) {
    throw new Error('TradeMate conformance connections must use the expected local test database and least-privilege role.');
  }
  return { url: url.toString(), host, database };
}

function assertTenant(tenantId, context, expectedTenant) {
  if (tenantId !== expectedTenant || context?.tenantId !== expectedTenant ||
      !RESERVED_TENANT.test(expectedTenant)) {
    throw new Error('Synthetic tenant binding failed.');
  }
}

async function connectRole(pool, role = null) {
  const client = await pool.connect();
  try {
    if (role) {
      await client.query('SET ROLE ' + role);
      const identity = await client.query('SELECT session_user, current_user, current_database()');
      if (identity.rows[0]?.session_user !== 'trademate_identity_login' ||
          identity.rows[0]?.current_user !== 'trademate_identity' ||
          identity.rows[0]?.current_database !== DB_NAME) {
        throw new Error('TradeMate Identity connection did not assume its reviewed restricted role.');
      }
    }
    return client;
  } catch (error) {
    client.release();
    throw error;
  }
}

export async function createDiiDelegatedAuthorityConformanceHarness({ tenantId, config }) {
  if (process.env.NODE_ENV !== 'test' ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true' ||
      !RESERVED_TENANT.test(tenantId ?? '') ||
      !config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('TradeMate harness is restricted to explicitly approved local test execution.');
  }
  const allowedKeys = new Set(['adminDatabaseUrl', 'appDatabaseUrl', 'identityDatabaseUrl']);
  if (Object.keys(config).some(key => !allowedKeys.has(key)) ||
      [...allowedKeys].some(key => typeof config[key] !== 'string')) {
    throw new Error('TradeMate harness configuration is incomplete or contains unsupported fields.');
  }

  const adminTarget = parseLocalTestUrl(config.adminDatabaseUrl, 'postgres');
  const appTarget = parseLocalTestUrl(config.appDatabaseUrl, 'trademate_app');
  const identityTarget = parseLocalTestUrl(config.identityDatabaseUrl, 'trademate_identity_login');
  if ([adminTarget, appTarget, identityTarget].some(target =>
    target.host !== adminTarget.host || target.database !== adminTarget.database)) {
    throw new Error('All TradeMate conformance roles must target the same disposable local database.');
  }

  const adminPool = new Pool({ connectionString: adminTarget.url, max: 1, connectionTimeoutMillis: 5000 });
  const appPool = new Pool({ connectionString: appTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const identityPool = new Pool({ connectionString: identityTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const fixtures = new Map();
  let closed = false;

  try {
    const [adminCheck, appCheck, identityCheck] = await Promise.all([
      adminPool.query('SELECT session_user, current_user, current_database(), rolsuper FROM pg_roles WHERE rolname = current_user'),
      appPool.query('SELECT session_user, current_user, current_database()'),
      (async () => {
        const client = await connectRole(identityPool, 'trademate_identity');
        try { return await client.query('SELECT session_user, current_user, current_database()'); }
        finally { client.release(); }
      })(),
    ]);
    if (adminCheck.rows[0]?.session_user !== 'postgres' ||
        adminCheck.rows[0]?.current_user !== 'postgres' ||
        adminCheck.rows[0]?.current_database !== DB_NAME ||
        adminCheck.rows[0]?.rolsuper !== true ||
        appCheck.rows[0]?.session_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_database !== DB_NAME ||
        identityCheck.rows[0]?.session_user !== 'trademate_identity_login' ||
        identityCheck.rows[0]?.current_user !== 'trademate_identity' ||
        identityCheck.rows[0]?.current_database !== DB_NAME) {
      throw new Error('TradeMate test connections did not resolve to the required database roles.');
    }
  } catch {
    await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    throw new Error('TradeMate local test database role preflight failed.');
  }

  async function withIdentity(operation) {
    const client = await connectRole(identityPool, 'trademate_identity');
    try { return await operation(client); }
    finally { client.release(); }
  }

  const provider = Object.freeze({
    contractVersion: '2.0.0',
    async authenticate() { return null; },
    async verifySession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, auth_time, expires_at FROM trademate_private.resolve_customer_identity_session($1)',
        [digest(sessionToken)],
      ));
      if (!result.rowCount) return null;
      return {
        subject: result.rows[0].subject,
        authTime: new Date(result.rows[0].auth_time).toISOString(),
        expiresAt: new Date(result.rows[0].expires_at).toISOString(),
      };
    },
    async revokeSession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return false;
      const result = await withIdentity(client => client.query(
        'SELECT logged_out_user_id FROM trademate_private.logout_presented_session($1)',
        [digest(sessionToken)],
      ));
      return result.rowCount === 1;
    },
    async getIdentity(subject, context) {
      if (closed || context?.tenantId !== tenantId || typeof subject !== 'string' || !UUID.test(subject)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, email, display_name, account_status FROM trademate_private.resolve_customer_identity($1::uuid)',
        [subject],
      ));
      if (!result.rowCount) return null;
      const row = result.rows[0];
      const status = row.account_status === 'deletion_pending' ? 'suspended' : row.account_status;
      if (!['active', 'suspended', 'closed'].includes(status)) return null;
      return { subject: row.subject, email: row.email, displayName: row.display_name, status };
    },
    async updateProfile() {
      throw Object.assign(new Error('Profile updates are outside this conformance harness.'), { code: 'CAPABILITY_NOT_CONFIGURED' });
    },
    async healthCheck(context) {
      if (closed || context?.tenantId !== tenantId) return false;
      const result = await withIdentity(client => client.query('SELECT 1 AS healthy'));
      return result.rows[0]?.healthy === 1;
    },
  });

  const harness = {
    provider,
    async createSyntheticIdentity(input, context) {
      assertTenant(tenantId, context, tenantId);
      if (closed || !input || input.email !== `dii-${context.runId}@conformance.example.test` ||
          typeof input.displayName !== 'string' || input.displayName !== 'DII Synthetic Lifecycle') {
        throw new Error('Synthetic identity fixture is invalid.');
      }
      const subject = randomUUID();
      const hash = passwordHash();
      const verificationHash = digest(randomBytes(32).toString('base64url'));
      const initialSessionToken = randomBytes(32).toString('base64url');
      const initialSessionHash = digest(initialSessionToken);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
      const client = await appPool.connect();
      try {
        await client.query('BEGIN');
        const registered = await client.query(
          'SELECT trademate_private.register_password_account($1, $2, $3, $4) AS user_id',
          [input.email, input.displayName, hash, verificationHash],
        );
        const userId = registered.rows[0]?.user_id;
        if (typeof userId !== 'string' || !UUID.test(userId)) throw new Error('TradeMate registration did not create a synthetic user.');
        const verified = await client.query(
          'SELECT verified_user_id::text AS user_id FROM trademate_private.complete_email_verification($1, $2, $3, $4, $5, $6)',
          [input.email, verificationHash, initialSessionHash, expiresAt, '127.0.0.1', 'dii-synthetic-conformance'],
        );
        if (verified.rowCount !== 1 || verified.rows[0].user_id !== userId) {
          throw new Error('TradeMate synthetic email verification did not activate the new account.');
        }
        await client.query('COMMIT');
        fixtures.set(userId, {
          passwordHash: hash,
          initialSessionToken,
          lastSessionToken: initialSessionToken,
          cancellationTokenHash: null,
          status: 'active',
        });
        return { subject: userId };
      } catch {
        await client.query('ROLLBACK').catch(() => undefined);
        throw new Error('TradeMate synthetic registration failed; inspect the isolated test database logs.');
      } finally {
        client.release();
      }
    },
    async createSyntheticSession(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || fixture.status !== 'active') throw new Error('Synthetic TradeMate identity is not active.');
      if (fixture.initialSessionToken) {
        const token = fixture.initialSessionToken;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = token;
        return { sessionToken: token };
      }
      const sessionToken = randomBytes(32).toString('base64url');
      const result = await withIdentity(client => client.query(
        'SELECT trademate_private.issue_customer_identity_password_login_session($1::uuid, $2, $3, $4, $5, $6) AS session_id',
        [subject, fixture.passwordHash, digest(sessionToken), new Date(Date.now() + 60 * 60 * 1000).toISOString(), '127.0.0.1', 'dii-synthetic-conformance'],
      ));
      if (!result.rows[0]?.session_id) throw new Error('TradeMate refused to issue a fresh synthetic session.');
      fixture.lastSessionToken = sessionToken;
      return { sessionToken };
    },
    async setSyntheticIdentityStatus(subject, status, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || !UUID.test(subject)) throw new Error('Synthetic TradeMate identity is not registered in this harness.');
      if (status === 'suspended' && fixture.status === 'active') {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const result = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (result.rowCount !== 1) return false;
        fixture.cancellationTokenHash = cancellationTokenHash;
        fixture.status = 'suspended';
        return true;
      }
      if (status === 'active' && fixture.status === 'suspended' && fixture.cancellationTokenHash) {
        const result = await appPool.query(
          'SELECT restored_user_id::text AS user_id FROM trademate_private.complete_account_deletion_cancellation($1)',
          [fixture.cancellationTokenHash],
        );
        if (result.rowCount !== 1 || result.rows[0].user_id !== subject) return false;
        fixture.cancellationTokenHash = null;
        fixture.status = 'active';
        return true;
      }
      if (status === 'closed' && fixture.status === 'active' && fixture.lastSessionToken) {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const requested = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (requested.rowCount !== 1) return false;

        // The 30-day grace period is shortened only inside this disposable
        // local test database. Finalization runs under the real worker role.
        const accelerated = await adminPool.query(
          "UPDATE public.user_deletion_requests SET scheduled_for = now() - interval '1 minute' WHERE user_id = $1 AND cancellation_token_hash = $2 AND cancelled_at IS NULL",
          [subject, cancellationTokenHash],
        );
        if (accelerated.rowCount !== 1) return false;

        const client = await adminPool.connect();
        try {
          await client.query('BEGIN');
          await client.query('SET LOCAL ROLE trademate_worker');
          const locked = await client.query(
            `SELECT u.id
               FROM public.users u
               JOIN public.user_deletion_requests d ON d.user_id = u.id
              WHERE u.id = $1
                AND u.status = 'deletion_pending'
                AND d.cancelled_at IS NULL
                AND d.scheduled_for <= now()
              FOR UPDATE OF u, d SKIP LOCKED`,
            [subject],
          );
          if (locked.rowCount !== 1) throw new Error('Synthetic deletion request was not due.');
          await client.query('DELETE FROM public.user_sessions WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_credentials WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_preferences WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_notifications WHERE user_id = $1', [subject]);
          await client.query(
            "UPDATE public.support_ticket_messages SET sender_user_id = NULL, sender_type = CASE WHEN sender_type = 'user' THEN 'system' ELSE sender_type END WHERE sender_user_id = $1",
            [subject],
          );
          await client.query('UPDATE public.marketplace_contracts SET accepted_by_user_id = NULL WHERE accepted_by_user_id = $1', [subject]);
          await client.query(
            `UPDATE public.users
                SET email = 'deleted+' || id::text || '@deleted.invalid',
                    phone_e164 = NULL,
                    display_name = 'Deleted user ' || left(id::text, 8),
                    preferred_locale = 'en',
                    country_code = NULL,
                    time_zone = NULL,
                    status = 'closed',
                    updated_at = now()
              WHERE id = $1 AND status = 'deletion_pending'`,
            [subject],
          );
          await client.query(
            'UPDATE public.user_deletion_requests SET cancellation_token_hash = NULL WHERE user_id = $1',
            [subject],
          );
          await client.query(
            `INSERT INTO public.audit_events
               (actor_user_id, event_type, entity_type, entity_id, metadata)
             VALUES (NULL, 'account.deletion_processed', 'user', $1,
                     '{"method":"anonymised","preserved_commercial_records":true}'::jsonb)`,
            [subject],
          );
          await client.query('COMMIT');
          fixture.status = 'closed';
          fixture.initialSessionToken = null;
          fixture.lastSessionToken = null;
          fixture.cancellationTokenHash = null;
          return true;
        } catch {
          await client.query('ROLLBACK').catch(() => undefined);
          return false;
        } finally {
          client.release();
        }
      }
      return false;
    },
    async deleteSyntheticIdentity(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture) return false;
      try {
        await adminPool.query('DELETE FROM public.users WHERE id = $1', [subject]);
        const remaining = await adminPool.query('SELECT 1 FROM public.users WHERE id = $1', [subject]);
        if (remaining.rowCount !== 0) return false;
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
        fixtures.delete(subject);
        return true;
      } catch {
        return false;
      }
    },
    async close() {
      if (closed) return;
      closed = true;
      for (const fixture of fixtures.values()) {
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
      }
      fixtures.clear();
      await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    },
  };

  return harness;
}
 + derived.toString('hex');
    } finally {
      derived.fill(0);
    }
  } finally {
    password.fill(0);
    salt.fill(0);
  }
};

function parseLocalTestUrl(value, expectedUser) {
  if (typeof value !== 'string' || value.length > 4096) throw new Error('A local disposable TradeMate test database URL is required.');
  const url = new URL(value);
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!['localhost', '127.0.0.1', '::1'].includes(host) ||
      database !== DB_NAME ||
      decodeURIComponent(url.username) !== expectedUser ||
      url.searchParams.has('sslmode') ||
      url.searchParams.has('options')) {
    throw new Error('TradeMate conformance connections must use the expected local test database and least-privilege role.');
  }
  return { url: url.toString(), host, database };
}

function assertTenant(tenantId, context, expectedTenant) {
  if (tenantId !== expectedTenant || context?.tenantId !== expectedTenant ||
      !RESERVED_TENANT.test(expectedTenant)) {
    throw new Error('Synthetic tenant binding failed.');
  }
}

async function connectRole(pool, role = null) {
  const client = await pool.connect();
  try {
    if (role) {
      await client.query('SET ROLE ' + role);
      const identity = await client.query('SELECT session_user, current_user, current_database()');
      if (identity.rows[0]?.session_user !== 'trademate_identity_login' ||
          identity.rows[0]?.current_user !== 'trademate_identity' ||
          identity.rows[0]?.current_database !== DB_NAME) {
        throw new Error('TradeMate Identity connection did not assume its reviewed restricted role.');
      }
    }
    return client;
  } catch (error) {
    client.release();
    throw error;
  }
}

export async function createDiiDelegatedAuthorityConformanceHarness({ tenantId, config }) {
  if (process.env.NODE_ENV !== 'test' ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true' ||
      !RESERVED_TENANT.test(tenantId ?? '') ||
      !config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('TradeMate harness is restricted to explicitly approved local test execution.');
  }
  const allowedKeys = new Set(['adminDatabaseUrl', 'appDatabaseUrl', 'identityDatabaseUrl']);
  if (Object.keys(config).some(key => !allowedKeys.has(key)) ||
      [...allowedKeys].some(key => typeof config[key] !== 'string')) {
    throw new Error('TradeMate harness configuration is incomplete or contains unsupported fields.');
  }

  const adminTarget = parseLocalTestUrl(config.adminDatabaseUrl, 'postgres');
  const appTarget = parseLocalTestUrl(config.appDatabaseUrl, 'trademate_app');
  const identityTarget = parseLocalTestUrl(config.identityDatabaseUrl, 'trademate_identity_login');
  if ([adminTarget, appTarget, identityTarget].some(target =>
    target.host !== adminTarget.host || target.database !== adminTarget.database)) {
    throw new Error('All TradeMate conformance roles must target the same disposable local database.');
  }

  const adminPool = new Pool({ connectionString: adminTarget.url, max: 1, connectionTimeoutMillis: 5000 });
  const appPool = new Pool({ connectionString: appTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const identityPool = new Pool({ connectionString: identityTarget.url, max: 2, connectionTimeoutMillis: 5000 });
  const fixtures = new Map();
  let closed = false;

  try {
    const [adminCheck, appCheck, identityCheck] = await Promise.all([
      adminPool.query('SELECT session_user, current_user, current_database(), rolsuper FROM pg_roles WHERE rolname = current_user'),
      appPool.query('SELECT session_user, current_user, current_database()'),
      (async () => {
        const client = await connectRole(identityPool, 'trademate_identity');
        try { return await client.query('SELECT session_user, current_user, current_database()'); }
        finally { client.release(); }
      })(),
    ]);
    if (adminCheck.rows[0]?.session_user !== 'postgres' ||
        adminCheck.rows[0]?.current_user !== 'postgres' ||
        adminCheck.rows[0]?.current_database !== DB_NAME ||
        adminCheck.rows[0]?.rolsuper !== true ||
        appCheck.rows[0]?.session_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_user !== 'trademate_app' ||
        appCheck.rows[0]?.current_database !== DB_NAME ||
        identityCheck.rows[0]?.session_user !== 'trademate_identity_login' ||
        identityCheck.rows[0]?.current_user !== 'trademate_identity' ||
        identityCheck.rows[0]?.current_database !== DB_NAME) {
      throw new Error('TradeMate test connections did not resolve to the required database roles.');
    }
  } catch {
    await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    throw new Error('TradeMate local test database role preflight failed.');
  }

  async function withIdentity(operation) {
    const client = await connectRole(identityPool, 'trademate_identity');
    try { return await operation(client); }
    finally { client.release(); }
  }

  const provider = Object.freeze({
    contractVersion: '2.0.0',
    async authenticate() { return null; },
    async verifySession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, auth_time, expires_at FROM trademate_private.resolve_customer_identity_session($1)',
        [digest(sessionToken)],
      ));
      if (!result.rowCount) return null;
      return {
        subject: result.rows[0].subject,
        authTime: new Date(result.rows[0].auth_time).toISOString(),
        expiresAt: new Date(result.rows[0].expires_at).toISOString(),
      };
    },
    async revokeSession(sessionToken, context) {
      if (closed || context?.tenantId !== tenantId || typeof sessionToken !== 'string' || !SESSION.test(sessionToken)) return false;
      const result = await withIdentity(client => client.query(
        'SELECT logged_out_user_id FROM trademate_private.logout_presented_session($1)',
        [digest(sessionToken)],
      ));
      return result.rowCount === 1;
    },
    async getIdentity(subject, context) {
      if (closed || context?.tenantId !== tenantId || typeof subject !== 'string' || !UUID.test(subject)) return null;
      const result = await withIdentity(client => client.query(
        'SELECT subject::text AS subject, email, display_name, account_status FROM trademate_private.resolve_customer_identity($1::uuid)',
        [subject],
      ));
      if (!result.rowCount) return null;
      const row = result.rows[0];
      const status = row.account_status === 'deletion_pending' ? 'suspended' : row.account_status;
      if (!['active', 'suspended', 'closed'].includes(status)) return null;
      return { subject: row.subject, email: row.email, displayName: row.display_name, status };
    },
    async updateProfile() {
      throw Object.assign(new Error('Profile updates are outside this conformance harness.'), { code: 'CAPABILITY_NOT_CONFIGURED' });
    },
    async healthCheck(context) {
      if (closed || context?.tenantId !== tenantId) return false;
      const result = await withIdentity(client => client.query('SELECT 1 AS healthy'));
      return result.rows[0]?.healthy === 1;
    },
  });

  const harness = {
    provider,
    async createSyntheticIdentity(input, context) {
      assertTenant(tenantId, context, tenantId);
      if (closed || !input || input.email !== `dii-${context.runId}@conformance.example.test` ||
          typeof input.displayName !== 'string' || input.displayName !== 'DII Synthetic Lifecycle') {
        throw new Error('Synthetic identity fixture is invalid.');
      }
      const subject = randomUUID();
      const hash = passwordHash();
      const verificationHash = digest(randomBytes(32).toString('base64url'));
      const initialSessionToken = randomBytes(32).toString('base64url');
      const initialSessionHash = digest(initialSessionToken);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
      const client = await appPool.connect();
      try {
        await client.query('BEGIN');
        const registered = await client.query(
          'SELECT trademate_private.register_password_account($1, $2, $3, $4) AS user_id',
          [input.email, input.displayName, hash, verificationHash],
        );
        const userId = registered.rows[0]?.user_id;
        if (typeof userId !== 'string' || !UUID.test(userId)) throw new Error('TradeMate registration did not create a synthetic user.');
        const verified = await client.query(
          'SELECT verified_user_id::text AS user_id FROM trademate_private.complete_email_verification($1, $2, $3, $4, $5, $6)',
          [input.email, verificationHash, initialSessionHash, expiresAt, '127.0.0.1', 'dii-synthetic-conformance'],
        );
        if (verified.rowCount !== 1 || verified.rows[0].user_id !== userId) {
          throw new Error('TradeMate synthetic email verification did not activate the new account.');
        }
        await client.query('COMMIT');
        fixtures.set(userId, {
          passwordHash: hash,
          initialSessionToken,
          lastSessionToken: initialSessionToken,
          cancellationTokenHash: null,
          status: 'active',
        });
        return { subject: userId };
      } catch {
        await client.query('ROLLBACK').catch(() => undefined);
        throw new Error('TradeMate synthetic registration failed; inspect the isolated test database logs.');
      } finally {
        client.release();
      }
    },
    async createSyntheticSession(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || fixture.status !== 'active') throw new Error('Synthetic TradeMate identity is not active.');
      if (fixture.initialSessionToken) {
        const token = fixture.initialSessionToken;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = token;
        return { sessionToken: token };
      }
      const sessionToken = randomBytes(32).toString('base64url');
      const result = await withIdentity(client => client.query(
        'SELECT trademate_private.issue_customer_identity_password_login_session($1::uuid, $2, $3, $4, $5, $6) AS session_id',
        [subject, fixture.passwordHash, digest(sessionToken), new Date(Date.now() + 60 * 60 * 1000).toISOString(), '127.0.0.1', 'dii-synthetic-conformance'],
      ));
      if (!result.rows[0]?.session_id) throw new Error('TradeMate refused to issue a fresh synthetic session.');
      fixture.lastSessionToken = sessionToken;
      return { sessionToken };
    },
    async setSyntheticIdentityStatus(subject, status, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture || !UUID.test(subject)) throw new Error('Synthetic TradeMate identity is not registered in this harness.');
      if (status === 'suspended' && fixture.status === 'active') {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const result = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (result.rowCount !== 1) return false;
        fixture.cancellationTokenHash = cancellationTokenHash;
        fixture.status = 'suspended';
        return true;
      }
      if (status === 'active' && fixture.status === 'suspended' && fixture.cancellationTokenHash) {
        const result = await appPool.query(
          'SELECT restored_user_id::text AS user_id FROM trademate_private.complete_account_deletion_cancellation($1)',
          [fixture.cancellationTokenHash],
        );
        if (result.rowCount !== 1 || result.rows[0].user_id !== subject) return false;
        fixture.cancellationTokenHash = null;
        fixture.status = 'active';
        return true;
      }
      if (status === 'closed' && fixture.status === 'active' && fixture.lastSessionToken) {
        const cancellationTokenHash = digest(randomBytes(32).toString('base64url'));
        const requested = await appPool.query(
          'SELECT delivery_email FROM trademate_private.request_presented_account_deletion($1, $2, $3)',
          [digest(fixture.lastSessionToken), fixture.passwordHash, cancellationTokenHash],
        );
        if (requested.rowCount !== 1) return false;

        // The 30-day grace period is shortened only inside this disposable
        // local test database. Finalization runs under the real worker role.
        const accelerated = await adminPool.query(
          "UPDATE public.user_deletion_requests SET scheduled_for = now() - interval '1 minute' WHERE user_id = $1 AND cancellation_token_hash = $2 AND cancelled_at IS NULL",
          [subject, cancellationTokenHash],
        );
        if (accelerated.rowCount !== 1) return false;

        const client = await adminPool.connect();
        try {
          await client.query('BEGIN');
          await client.query('SET LOCAL ROLE trademate_worker');
          const locked = await client.query(
            `SELECT u.id
               FROM public.users u
               JOIN public.user_deletion_requests d ON d.user_id = u.id
              WHERE u.id = $1
                AND u.status = 'deletion_pending'
                AND d.cancelled_at IS NULL
                AND d.scheduled_for <= now()
              FOR UPDATE OF u, d SKIP LOCKED`,
            [subject],
          );
          if (locked.rowCount !== 1) throw new Error('Synthetic deletion request was not due.');
          await client.query('DELETE FROM public.user_sessions WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_credentials WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_preferences WHERE user_id = $1', [subject]);
          await client.query('DELETE FROM public.user_notifications WHERE user_id = $1', [subject]);
          await client.query(
            "UPDATE public.support_ticket_messages SET sender_user_id = NULL, sender_type = CASE WHEN sender_type = 'user' THEN 'system' ELSE sender_type END WHERE sender_user_id = $1",
            [subject],
          );
          await client.query('UPDATE public.marketplace_contracts SET accepted_by_user_id = NULL WHERE accepted_by_user_id = $1', [subject]);
          await client.query(
            `UPDATE public.users
                SET email = 'deleted+' || id::text || '@deleted.invalid',
                    phone_e164 = NULL,
                    display_name = 'Deleted user ' || left(id::text, 8),
                    preferred_locale = 'en',
                    country_code = NULL,
                    time_zone = NULL,
                    status = 'closed',
                    updated_at = now()
              WHERE id = $1 AND status = 'deletion_pending'`,
            [subject],
          );
          await client.query(
            'UPDATE public.user_deletion_requests SET cancellation_token_hash = NULL WHERE user_id = $1',
            [subject],
          );
          await client.query(
            `INSERT INTO public.audit_events
               (actor_user_id, event_type, entity_type, entity_id, metadata)
             VALUES (NULL, 'account.deletion_processed', 'user', $1,
                     '{"method":"anonymised","preserved_commercial_records":true}'::jsonb)`,
            [subject],
          );
          await client.query('COMMIT');
          fixture.status = 'closed';
          fixture.initialSessionToken = null;
          fixture.lastSessionToken = null;
          fixture.cancellationTokenHash = null;
          return true;
        } catch {
          await client.query('ROLLBACK').catch(() => undefined);
          return false;
        } finally {
          client.release();
        }
      }
      return false;
    },
    async deleteSyntheticIdentity(subject, context) {
      assertTenant(tenantId, context, tenantId);
      const fixture = fixtures.get(subject);
      if (closed || !fixture) return false;
      try {
        await adminPool.query('DELETE FROM public.users WHERE id = $1', [subject]);
        const remaining = await adminPool.query('SELECT 1 FROM public.users WHERE id = $1', [subject]);
        if (remaining.rowCount !== 0) return false;
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
        fixtures.delete(subject);
        return true;
      } catch {
        return false;
      }
    },
    async close() {
      if (closed) return;
      closed = true;
      for (const fixture of fixtures.values()) {
        fixture.passwordHash = null;
        fixture.initialSessionToken = null;
        fixture.lastSessionToken = null;
        fixture.cancellationTokenHash = null;
      }
      fixtures.clear();
      await Promise.allSettled([adminPool.end(), appPool.end(), identityPool.end()]);
    },
  };

  return harness;
}
