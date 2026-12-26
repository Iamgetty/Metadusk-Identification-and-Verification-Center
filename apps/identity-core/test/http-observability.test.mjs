import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

async function withServer(server, run) {
  await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', error => error ? reject(error) : resolve()));
  try { await run('http://127.0.0.1:' + server.address().port); }
  finally { await new Promise(resolve => server.close(resolve)); }
}

test('HTTP telemetry emits request ID and redacted structured completion record', async () => {
  const records = [];
  const server = createIdentityHttpServer({
    identityService: {}, authenticationService: {}, logger: record => records.push(record),
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/health/live', { headers: { authorization: 'Bearer sensitive-token' } });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('x-request-id'), /^[0-9a-f-]{36}$/);
    await response.arrayBuffer();
  });
  assert.equal(records.length, 1);
  assert.deepEqual(Object.keys(records[0]).sort(), ['durationMs', 'event', 'method', 'requestId', 'statusCode'].sort());
  assert.equal(records[0].event, 'http_request');
  assert.equal(records[0].method, 'GET');
  assert.equal(records[0].statusCode, 200);
  assert.equal(JSON.stringify(records).includes('sensitive-token'), false);
  assert.equal(JSON.stringify(records).includes('/health/live'), false);
});


test('delegated login forwards credentials to the customer authority without recording them in HTTP telemetry', async (t) => {
  const records = [];
  const received = [];
  const token = 'customer-session-token'.padEnd(48, 'x');
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {
      async login(credentials, context) {
        received.push({ credentials, context });
        return {
          token,
          expiresAt,
          identity: { id: 'mdi_ext_dGVuYW50LWE.Y3VzdG9tZXItdXNlci0x', email: 'person@example.com', displayName: 'Customer User', status: 'active' },
        };
      },
    },
    logger: record => records.push(record),
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/v1/sessions', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'delegated-login-test' },
      body: JSON.stringify({ email: 'person@example.com', password: 'do-not-log-this-password' }),
    });
    assert.equal(response.status, 201);
    assert.match(response.headers.get('set-cookie'), /__Host-mdi_session=/);
    await response.arrayBuffer();
  });
  assert.equal(received.length, 1);
  assert.equal(received[0].credentials.password, 'do-not-log-this-password');
  assert.equal(received[0].context.userAgent, 'delegated-login-test');
  assert.equal(records.length, 1);
  const telemetry = JSON.stringify(records);
  assert.equal(telemetry.includes('do-not-log-this-password'), false);
  assert.equal(telemetry.includes('person@example.com'), false);
  assert.equal(telemetry.includes(token), false);
  assert.deepEqual(Object.keys(records[0]).sort(), ['durationMs', 'event', 'method', 'requestId', 'statusCode'].sort());
});

test('MFA login challenge issues no session until the customer second factor succeeds and telemetry is redacted', async () => {
  const records = [];
  const challengeToken = 'opaque-mfa-challenge-token'.padEnd(48, 'x');
  const sessionToken = 'customer-session-after-mfa'.padEnd(48, 'y');
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const calls = [];
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {
      async login(credentials) {
        assert.equal(credentials.password, 'first-factor-password');
        return { requiresTwoFactor: true, challengeToken, expiresAt };
      },
      async completeMfaLogin(input) {
        calls.push(input);
        return {
          token: sessionToken,
          expiresAt,
          identity: { id: 'mdi_ext_dGVuYW50LWE.Y3VzdG9tZXItdXNlci0x', email: 'person@example.com', displayName: 'Customer User', status: 'active' },
        };
      },
    },
    logger: record => records.push(record),
  });
  await withServer(server, async origin => {
    const first = await fetch(origin + '/v1/sessions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'person@example.com', password: 'first-factor-password' }),
    });
    assert.equal(first.status, 202);
    assert.equal(first.headers.get('set-cookie'), null);
    assert.deepEqual(await first.json(), { requiresTwoFactor: true, challengeToken, expiresAt });

    const second = await fetch(origin + '/v1/sessions/mfa/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challengeToken, code: '123456' }),
    });
    assert.equal(second.status, 201);
    assert.match(second.headers.get('set-cookie'), /__Host-mdi_session=/);
    assert.equal((await second.json()).session.token, sessionToken);
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].challengeToken, challengeToken);
  assert.equal(calls[0].method, 'totp');
  assert.equal(calls[0].response, '123456');
  const telemetry = JSON.stringify(records);
  for (const secret of ['first-factor-password', challengeToken, '123456', sessionToken, 'person@example.com']) {
    assert.equal(telemetry.includes(secret), false);
  }
  assert.equal(records.length, 2);
});

test('HTTP telemetry logger failures do not break request responses', async () => {
  const server = createIdentityHttpServer({
    identityService: {}, authenticationService: {}, logger: () => { throw new Error('logging backend down'); },
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/health/live');
    assert.equal(response.status, 200);
    await response.arrayBuffer();
  });
});

test('HTTP server rejects a malformed logger dependency', () => {
  assert.throws(() => createIdentityHttpServer({
    identityService: {}, authenticationService: {}, logger: true,
  }), /logger must be a function/);
});


test('readiness endpoint fails closed when an external dependency is unavailable', async () => {
  const server = createIdentityHttpServer({
    identityService: {}, authenticationService: {}, readinessCheck: async () => false, logger: () => {},
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/health/ready');
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { status: 'not_ready', service: 'metadusk-identity-core' });
  });
});

test('readiness endpoint returns ready only when every dependency is healthy', async () => {
  const server = createIdentityHttpServer({
    identityService: {}, authenticationService: {}, readinessCheck: async () => true, logger: () => {},
  });
  await withServer(server, async origin => {
    const response = await fetch(origin + '/health/ready');
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: 'ready', service: 'metadusk-identity-core' });
  });
});


test('HTTP telemetry excludes query strings, cookies, forwarded IPs and caller-controlled headers', async () => {
  const records = [];
  const server = createIdentityHttpServer({
    identityService: {}, authenticationService: {}, logger: record => records.push(record),
  });
  const secrets = [
    'query-access-token-should-never-be-logged',
    'private@example.test',
    'cookie-session-secret-value',
    'forwarded-client-ip-secret',
    'caller-agent-secret',
  ];
  await withServer(server, async origin => {
    const response = await fetch(origin + '/health/live?access_token=' + encodeURIComponent(secrets[0]) +
      '&email=' + encodeURIComponent(secrets[1]), {
      headers: {
        authorization: 'Bearer ' + 'a'.repeat(48),
        cookie: '__Host-mdi_session=' + secrets[2],
        'x-forwarded-for': secrets[3],
        'user-agent': secrets[4],
      },
    });
    assert.equal(response.status, 200);
    await response.arrayBuffer();
  });
  assert.equal(records.length, 1);
  assert.deepEqual(Object.keys(records[0]).sort(),
    ['durationMs', 'event', 'method', 'requestId', 'statusCode'].sort());
  const telemetry = JSON.stringify(records);
  for (const secret of secrets) assert.equal(telemetry.includes(secret), false);
  assert.equal(telemetry.includes('authorization'), false);
  assert.equal(telemetry.includes('cookie'), false);
  assert.equal(telemetry.includes('x-forwarded-for'), false);
});


test('default HTTP telemetry sink is disabled unless an explicitly reviewed logger is injected', async () => {
  const originalWrite = process.stdout.write;
  const telemetryWrites = [];
  process.stdout.write = function (chunk, ...args) {
    const value = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    if (value.includes('"event":"http_request"')) telemetryWrites.push(value);
    return originalWrite.call(this, chunk, ...args);
  };
  try {
    const server = createIdentityHttpServer({ identityService: {}, authenticationService: {} });
    await withServer(server, async origin => {
      const response = await fetch(origin + '/health/live');
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    });
    assert.equal(telemetryWrites.length, 0);
  } finally {
    process.stdout.write = originalWrite;
  }
});

test('DII production deployment templates disable container and tunnel log persistence', async () => {
  const { readFile } = await import('node:fs/promises');
  const production = await readFile(new URL('../deploy/docker-compose.production.yml', import.meta.url), 'utf8');
  const firstParty = await readFile(new URL('../deploy/docker-compose.first-party-production.yml', import.meta.url), 'utf8');
  const tunnel = await readFile(new URL('../deploy/systemd/cloudflared-dii.service', import.meta.url), 'utf8');
  assert.match(production, /logging:\s*driver:\s*none/m);
  assert.match(firstParty, /logging:\s*driver:\s*none/m);
  assert.match(tunnel, /--log-driver none/);
  assert.match(tunnel, /StandardOutput=null/);
  assert.match(tunnel, /StandardError=null/);
});
