import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { once } from 'node:events';

async function unusedPort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Could not allocate a test port.');
  const port = address.port;
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}

test('DII starts and serves identity operations without any database configuration', async t => {
  const port = await unusedPort();
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(port),
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([once(child, 'exit'), new Promise(resolve => setTimeout(resolve, 3000))]);
    }
  });

  const base = 'http://127.0.0.1:' + port;
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await fetch(base + '/health/ready');
      if (response.status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(ready, true, 'database-free DII failed to become ready: ' + stderr);

  const response = await fetch(base + '/v1/identities', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email: 'synthetic-db-free@example.test',
      displayName: 'Synthetic DB-Free User',
      password: 'Synthetic-Only-Password-123!',
    }),
  });
  assert.equal(response.status, 201, 'database-free identity registration failed: ' + stderr);
  const payload = await response.json();
  assert.equal(payload.identity.email, 'synthetic-db-free@example.test');
});


test('MIS persistence provider selection fails closed and never falls back to memory', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_PERSISTENCE_PROVIDER: 'metadusk-mis',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0, 'unqualified MIS mode must not start');
  assert.match(stderr, /MIS persistence provider is not implemented or qualified/);
  assert.match(stderr, /refusing fallback to memory or customer PostgreSQL/);
});

test('Metadusk first-party authority fails closed when database-free persistence is requested', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_AUTO_MIGRATE: 'false',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0, 'Metadusk authority must not silently start with incomplete in-memory security state.');
  assert.match(stderr, /Metadusk Identity startup failed \(STARTUP_FAILED\)/);
});

test('Metadusk first-party customer-owned PostgreSQL mode requires its explicit customer URL and never falls back', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_PERSISTENCE: 'postgres',
      IDENTITY_DATABASE_OWNER: 'customer',
      IDENTITY_AUTO_MIGRATE: 'false',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0);
  assert.match(stderr, /Metadusk Identity startup failed \(STARTUP_FAILED\)/);
});

test('Metadusk first-party customer-owned PostgreSQL mode forbids runtime schema writes', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_PERSISTENCE: 'postgres',
      IDENTITY_DATABASE_OWNER: 'customer',
      IDENTITY_AUTO_MIGRATE: 'true',
      IDENTITY_CUSTOMER_DATABASE_URL: 'postgresql://synthetic.invalid/unused_test_db',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0);
  assert.match(stderr, /Metadusk Identity startup failed \(STARTUP_FAILED\)/);
});



test('Metadusk staging preview uses memory-only state, ephemeral signing and bounded process-local throttling', async t => {
  const port = await unusedPort();
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'staging',
      HOST: '127.0.0.1',
      PORT: String(port),
      IDENTITY_AUTHORITY: 'metadusk',
      IDENTITY_STAGING_EPHEMERAL_PREVIEW: 'true',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_AUTO_MIGRATE: 'false',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_CUSTOMER_TENANT_ID: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: '',
      IDENTITY_MFA_ENCRYPTION_KEY: '',
      IDENTITY_DATABASE_OWNER: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([once(child, 'exit'), new Promise(resolve => setTimeout(resolve, 3000))]);
    }
  });

  const base = 'http://127.0.0.1:' + port;
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await fetch(base + '/health/ready');
      if (response.status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(ready, true, 'ephemeral Metadusk preview failed to become ready: ' + stderr);

  const created = await fetch(base + '/v1/identities', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email: 'preview-only@example.test',
      displayName: 'Preview Only',
      password: 'Preview-Only-Password-123!',
    }),
  });
  assert.equal(created.status, 201, 'ephemeral preview identity registration failed: ' + stderr);
  const payload = await created.json();
  assert.equal(payload.identity.email, 'preview-only@example.test');

  const discovery = await fetch(base + '/.well-known/openid-configuration');
  assert.equal(discovery.status, 200);
  const jwks = await fetch(base + '/oauth2/jwks');
  assert.equal(jwks.status, 200);
  assert.equal((await jwks.json()).keys.length, 1);

  const login = await fetch(base + '/v1/sessions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email: 'preview-only@example.test',
      password: 'Preview-Only-Password-123!',
    }),
  });
  assert.equal(login.status, 201, 'ephemeral preview login failed: ' + stderr);
  const session = await login.json();
  const mfa = await fetch(base + '/v1/mfa/enrollments', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer ' + session.session.token,
    },
    body: JSON.stringify({ method: 'totp' }),
  });
  assert.equal(mfa.status, 501, 'ephemeral preview must explicitly report durable MFA as unavailable');
});

test('ephemeral Metadusk preview refuses production, PostgreSQL and configured database URLs', async () => {
  for (const overrides of [
    { NODE_ENV: 'production' },
    { NODE_ENV: 'staging', IDENTITY_PERSISTENCE: 'postgres' },
    { NODE_ENV: 'staging', DATABASE_URL: 'postgresql://forbidden.invalid/db' },
  ]) {
    const child = spawn(process.execPath, ['src/index.mjs'], {
      cwd: new URL('..', import.meta.url),
      env: {
        ...process.env,
        NODE_ENV: 'staging',
        IDENTITY_AUTHORITY: 'metadusk',
        IDENTITY_STAGING_EPHEMERAL_PREVIEW: 'true',
        IDENTITY_PERSISTENCE: 'memory',
        IDENTITY_AUTO_MIGRATE: 'false',
        IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
        IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
        IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
        IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
        IDENTITY_CUSTOMER_TENANT_ID: '',
        IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
        IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
        IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: '',
        IDENTITY_MFA_ENCRYPTION_KEY: '',
        IDENTITY_DATABASE_OWNER: '',
        DATABASE_URL: '',
        IDENTITY_DATABASE_URL: '',
          IDENTITY_CUSTOMER_DATABASE_URL: '',
        ...overrides,
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => { stderr += chunk; });
    const [code] = await once(child, 'exit');
    assert.notEqual(code, 0);
    assert.match(stderr, /Metadusk Identity startup failed/);
  }
});


test('staging customer authority refuses process-local identity and session fallback', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'staging',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_CUSTOMER_TENANT_ID: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0);
  assert.match(stderr, /Metadusk Identity startup failed \(STARTUP_FAILED\)/);
});

test('customer-delegated DII runtime starts without DII or customer metadata database configuration', async t => {
  const port = await unusedPort();
  const directory = await mkdtemp(join(tmpdir(), 'dii-db-free-customer-'));
  const providerPath = join(directory, 'provider.mjs');
  await writeFile(providerPath, `
    export async function createCustomerIdentityProvider() {
      const identities = new Map([['customer-subject-1', {
        subject: 'customer-subject-1',
        email: 'database-free@example.test',
        displayName: 'Database-Free Customer',
        status: 'active',
      }]]);
      const sessions = new Map();
      return {
        contractVersion: '2.0.0',
        async authenticate(credentials) {
          if (credentials.email !== 'database-free@example.test' ||
              credentials.password !== 'customer-owned-password') return null;
          const sessionToken = 'customer-session-token-'.padEnd(48, 'x');
          const authTime = new Date().toISOString();
          const expiresAt = new Date(Date.now() + 600000).toISOString();
          sessions.set(sessionToken, { subject: 'customer-subject-1', authTime, expiresAt });
          return { subject: 'customer-subject-1', sessionToken, authTime, expiresAt };
        },
        async verifySession(token) { return sessions.get(token) ?? null; },
        async revokeSession(token) { return sessions.delete(token); },
        async getIdentity(subject) { return identities.get(subject) ?? null; },
        async updateProfile(subject, patch) {
          const identity = identities.get(subject);
          if (!identity) return null;
          const updated = { ...identity, ...patch };
          identities.set(subject, updated);
          return updated;
        },
        async healthCheck() { return true; },
      };
    }
  `);
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'staging',
      HOST: '127.0.0.1',
      PORT: String(port),
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: providerPath,
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_CUSTOMER_TENANT_ID: 'db-free-customer-test',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([once(child, 'exit'), new Promise(resolve => setTimeout(resolve, 3000))]);
    }
    await rm(directory, { recursive: true, force: true });
  });

  const base = 'http://127.0.0.1:' + port;
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await fetch(base + '/health/ready');
      if (response.status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(ready, true, 'customer-delegated database-free DII failed readiness: ' + stderr);
  assert.equal(child.exitCode, null, 'customer-delegated database-free DII exited unexpectedly: ' + stderr);

  const login = await fetch(base + '/v1/sessions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email: 'database-free@example.test',
      password: 'customer-owned-password',
    }),
  });
  assert.equal(login.status, 201, 'database-free delegated login must succeed');
  const authenticated = await login.json();
  assert.equal(authenticated.identity.email, 'database-free@example.test');
  assert.equal(authenticated.session.token, 'customer-session-token-'.padEnd(48, 'x'));

  const headers = {
    authorization: 'Bearer ' + authenticated.session.token,
    'content-type': 'application/json',
  };
  const currentIdentity = await fetch(base + '/v1/identities/me', { headers });
  assert.equal(currentIdentity.status, 200);
  assert.equal((await currentIdentity.json()).identity.displayName, 'Database-Free Customer');

  const profileUpdate = await fetch(base + '/v1/identities/me', {
    method: 'PATCH',
    headers,
    body: JSON.stringify({ displayName: 'Updated Without DII Database' }),
  });
  assert.equal(profileUpdate.status, 200);
  assert.equal((await profileUpdate.json()).identity.displayName, 'Updated Without DII Database');

  const logout = await fetch(base + '/v1/sessions/current', {
    method: 'DELETE',
    headers,
  });
  assert.equal(logout.status, 204);

  const rejectedAfterLogout = await fetch(base + '/v1/identities/me', { headers });
  assert.equal(rejectedAfterLogout.status, 401,
    'customer-owned session revocation must take effect without a DII database');
});



test('generic customer database authentication provider remains selectable outside the delegated launch profile', async t => {
  const port = await unusedPort();
  const directory = await mkdtemp(join(process.cwd(), '.dii-customer-auth-provider-'));
  const providerPath = join(directory, 'provider.mjs');
  await writeFile(providerPath, `
export async function createCustomerDatabaseAuthenticationProvider() {
  return {
    contractVersion: '1.0.0',
    sessionTtlSeconds: 3600,
    async findCredentialByEmail() { return null; },
    async createSession() { return false; },
    async createMfaLoginChallenge() { return false; },
    async completeMfaLogin() { return null; },
    async verifySession() { return null; },
    async revokeSession() { return false; },
    async getIdentity() { return null; },
    async healthCheck() { return true; },
  };
}
`, { mode: 0o600 });
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      HOST: '127.0.0.1',
      PORT: String(port),
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: providerPath,
      IDENTITY_CUSTOMER_TENANT_ID: 'tenant-runtime-test',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([once(child, 'exit'), new Promise(resolve => setTimeout(resolve, 3000))]);
    }
    await rm(directory, { recursive: true, force: true });
  });

  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await fetch('http://127.0.0.1:' + port + '/health/ready');
      if (response.status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(ready, true, 'generic customer database authentication runtime failed: ' + stderr);
});

test('standalone production starts without database or customer services and disables token issuance', async t => {
  const port = await unusedPort();
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'production',
      IDENTITY_RUNTIME_PROFILE: 'standalone',
      IDENTITY_PRODUCTION_RELEASE_APPROVED: 'true',
      IDENTITY_PRODUCTION_RELEASE_ID: 'dii-standalone-test-release',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_AUTO_MIGRATE: 'false',
      IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE: 'true',
      IDENTITY_STANDALONE_SINGLE_INSTANCE: 'true',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
      IDENTITY_SELF_HOSTED_NETWORK_MODE: 'systemd',
      HOST: '127.0.0.1',
      PORT: String(port),
      IDENTITY_ISSUER: 'https://identity.customer.example',
      IDENTITY_TOKEN_AUDIENCES: 'customer-api',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([once(child, 'exit'), new Promise(resolve => setTimeout(resolve, 3000))]);
    }
  });

  const base = 'http://127.0.0.1:' + port;
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await fetch(base + '/health/ready');
      if (response.status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(ready, true, 'standalone DII failed readiness: ' + stderr);

  const discovery = await fetch(base + '/.well-known/openid-configuration');
  assert.equal(discovery.status, 404, 'standalone mode must not advertise OIDC without durable protocol state');
  const jwks = await fetch(base + '/oauth2/jwks');
  assert.equal(jwks.status, 404, 'standalone mode must not expose process-local signing keys');
  const token = await fetch(base + '/oauth2/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials',
  });
  assert.equal(token.status, 400, 'standalone mode must disable OAuth token issuance');
});

