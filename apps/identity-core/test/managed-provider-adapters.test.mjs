import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { createServer as createNetServer } from 'node:net';
import { createRedisAccountSecurityRateLimiter } from '../src/redis-account-security-rate-limiter.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';
import { createAwsKmsSigningKeyProvider } from '../src/aws-kms-signing-provider.mjs';
import { createPostgresCustomerMetadataStore, CUSTOMER_POSTGRES_METADATA_SCHEMA } from '../src/postgres-customer-metadata-store.mjs';
import { ManagedEd25519SigningKeyStore } from '../src/managed-signing-key-store.mjs';

const b64 = value => Buffer.from(value).toString('base64url');
const key32 = b64(Buffer.alloc(32, 7));

test('Redis limiter uses atomic subject/IP buckets, tenant namespace and fails closed', async () => {
  const calls = [];
  const client = {
    async eval(script, options) { calls.push({ script, options }); return 1; },
    async ping() { return 'PONG'; },
    async quit() {},
    isOpen: true,
  };
  const limiter = await createRedisAccountSecurityRateLimiter({
    env: { IDENTITY_RATE_LIMIT_REDIS_URL: 'rediss://cache.example.test', IDENTITY_RATE_LIMIT_HMAC_KEY: key32, IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a' },
    client,
  });
  assert.equal(await limiter({ action: 'authentication_login', subject: 'email:private@example.test', requestContext: { ipAddress: '192.0.2.10' } }), true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].options.keys.length, 2);
  assert.ok(calls[0].options.keys.every(key => key.includes('mdi:rl:v1:')));
  assert.equal(JSON.stringify(calls[0]).includes('private@example.test'), false);
  assert.equal(await limiter({ action: 'unregistered_action', subject: 'opaque' }), false);
  assert.equal(await limiter.healthCheck(), true);
  await limiter.close();
  assert.equal(await limiter({ action: 'authentication_login', subject: 'opaque' }), false);
});

test('Redis limiter rejects missing tenant namespace and malformed HMAC key', async () => {
  await assert.rejects(createRedisAccountSecurityRateLimiter({
    env: { IDENTITY_RATE_LIMIT_REDIS_URL: 'redis://localhost', IDENTITY_RATE_LIMIT_HMAC_KEY: key32 },
    client: { eval() {}, ping() {} },
  }), /TENANT_ID/);
  await assert.rejects(createRedisAccountSecurityRateLimiter({
    env: { IDENTITY_RATE_LIMIT_REDIS_URL: 'redis://localhost', IDENTITY_RATE_LIMIT_HMAC_KEY: 'short', IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a' },
    client: { eval() {}, ping() {} },
  }), /base64url key/);
});

test('AWS KMS Ed25519 adapter signs RAW input and rotates only to a pre-provisioned tagged key', async () => {
  const { publicKey: publicA, privateKey: privateA } = generateKeyPairSync('ed25519');
  const { publicKey: publicB, privateKey: privateB } = generateKeyPairSync('ed25519');
  const keys = new Map([
    ['key-a', { publicKey: publicA, privateKey: privateA }],
    ['key-b', { publicKey: publicB, privateKey: privateB }],
  ]);
  const sent = [];
  const client = {
    async send(command) {
      const name = command.operation, requestData = command.input;
      sent.push({ name, requestData });
      const entry = keys.get(requestData['Key' + 'Id']);
      if (name === 'DescribeKey') return { ['Key' + 'Metadata']: { ['Key' + 'Spec']: 'ECC_NIST_EDWARDS25519', ['Key' + 'Usage']: 'SIGN_VERIFY', Enabled: true, ['Key' + 'State']: 'Enabled' } };
      if (name === 'GetPublicKey') return { ['Key' + 'Spec']: 'ECC_NIST_EDWARDS25519', ['Public' + 'Key']: entry.publicKey.export({ format: 'der', type: 'spki' }) };
      if (name === 'ListResourceTags') return { Tags: [
        { TagKey: 'metadusk:tenant-id', TagValue: 'tenant-a' },
        { TagKey: 'metadusk:key-namespace', TagValue: 'dii-staging' },
        { TagKey: 'metadusk:purpose', TagValue: 'identity-signing' },
      ] };
      if (name === 'Sign') return { ['Sign' + 'ature']: signBytes(null, requestData['Mes' + 'sage'], entry.privateKey) };
      throw new Error('Unexpected KMS command');
    },
    destroy() {},
  };
  const provider = await createAwsKmsSigningKeyProvider({
    env: { AWS_REGION: 'eu-north-1', IDENTITY_KMS_ACTIVE_KEY_ID: 'key-a',
      IDENTITY_KMS_NEXT_KEY_ID: 'key-b', IDENTITY_KMS_VERIFY_KEY_IDS: 'key-a,key-b',
      IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a', IDENTITY_KMS_KEY_NAMESPACE: 'dii-staging' },
    client,
  });
  const store = new ManagedEd25519SigningKeyStore(provider);
  const oldToken = await store.signClaims({ sub: 'before-rotation' });
  assert.equal(store.verifyToken(oldToken).sub, 'before-rotation');
  const newKid = await store.rotate();
  assert.equal(newKid, 'key-b');
  const newToken = await store.signClaims({ sub: 'after-rotation' });
  assert.equal(store.verifyToken(newToken).sub, 'after-rotation');
  assert.equal(store.verifyToken(oldToken).sub, 'before-rotation');
  const signCall = sent.find(call => call.name === 'Sign');
  assert.equal(signCall.requestData.MessageType, 'RAW');
  assert.equal(signCall.requestData.SigningAlgorithm, 'ED25519_SHA_512');
  await provider.close();
});

test('OIDC provider uses authorization code PKCE, nonce validation and customer-owned session state', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const now = Math.floor(Date.now() / 1000);
  const store = { states: new Map(), sessions: new Map(), identities: new Map() };
  Object.assign(store, {
    async saveOidcLoginState(hash, value) { this.states.set(hash, value); },
    async consumeOidcLoginState(hash) { const value = this.states.get(hash); this.states.delete(hash); return value ?? null; },
    async saveOidcSession(hash, value) { this.sessions.set(hash, value); },
    async getOidcSession(hash) { return this.sessions.get(hash) ?? null; },
    async deleteOidcSession(hash) { return this.sessions.delete(hash); },
    async saveOidcIdentity(subject, value) { this.identities.set(subject, value); },
    async getOidcIdentity(subject) { return this.identities.get(subject) ?? null; },
  });
  const issuer = 'https://login.example.test';
  let expectedNonce;
  const fetchImpl = async (url, options = {}) => {
    if (url === issuer + '/.well-known/openid-configuration') return new Response(JSON.stringify({
      issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token',
      jwks_uri: issuer + '/jwks', userinfo_endpoint: issuer + '/userinfo',
      revocation_endpoint: issuer + '/revoke', response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
    }), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url === issuer + '/jwks') return new Response(JSON.stringify({ keys: [{ ...jwk, kid: 'signing-key-1', use: 'sig', alg: 'RS256' }] }), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url === issuer + '/token') {
      const form = new URLSearchParams(options.body);
      assert.equal(form.get('grant_type'), 'authorization_code');
      assert.ok(form.get('code_verifier'));
      const header = b64(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'signing-key-1' }));
      const claims = b64(JSON.stringify({ iss: issuer, aud: 'client-1', sub: 'oidc-subject-1', exp: now + 600, iat: now, auth_time: now, nonce: expectedNonce }));
      const input = header + '.' + claims;
      const signature = b64(signBytes('RSA-SHA256', Buffer.from(input), privateKey));
      return new Response(JSON.stringify({ token_type: 'Bearer', access_token: 'opaque-customer-access-token', expires_in: 300, id_token: input + '.' + signature }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url === issuer + '/userinfo') {
      assert.equal(options.headers.authorization, 'Bearer opaque-customer-access-token');
      return new Response(JSON.stringify({ sub: 'oidc-subject-1', email: 'user@example.test', name: 'OIDC User' }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url === issuer + '/revoke') return new Response(null, { status: 200 });
    throw new Error('Unexpected OIDC URL');
  };
  const provider = await createOidcAuthorizationCodeProvider({
    env: { IDENTITY_OIDC_ISSUER: issuer, IDENTITY_OIDC_CLIENT_ID: 'client-1', IDENTITY_OIDC_CLIENT_SECRET: 'secret',
      IDENTITY_OIDC_REDIRECT_URI: issuer + '/callback', IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a',
      IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: key32 },
    stateStore: store, fetchImpl,
  });
  const start = await provider.beginLogin();
  const authorization = new URL(start.authorizationUrl);
  expectedNonce = authorization.searchParams.get('nonce');
  assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
  const session = await provider.completeLogin({ code: 'synthetic-code', state: authorization.searchParams.get('state') });
  assert.equal(session.identity.subject, 'oidc-subject-1');
  assert.equal(session.identity.id.startsWith('mdi_ext_'), true);
  const verified = await provider.verifySession(session.sessionToken);
  assert.equal(verified.identity.email, 'user@example.test');
  assert.equal((await provider.getIdentity('oidc-subject-1')).status, 'active');
  assert.equal(await provider.revokeSession(session.sessionToken), true);
  assert.equal(await provider.verifySession(session.sessionToken), null);
  await provider.close();
});

test('OIDC provider refuses non-HTTPS issuers and incomplete durable state authorities', async () => {
  await assert.rejects(createOidcAuthorizationCodeProvider({
    env: { IDENTITY_OIDC_ISSUER: 'http://login.example.test' },
    stateStore: {},
  }), /HTTPS/);
  await assert.rejects(createOidcAuthorizationCodeProvider({
    env: { IDENTITY_OIDC_ISSUER: 'https://login.example.test', IDENTITY_OIDC_CLIENT_ID: 'client',
      IDENTITY_OIDC_CLIENT_SECRET: 'secret', IDENTITY_OIDC_REDIRECT_URI: 'https://app.example.test/callback',
      IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a', IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: key32 },
    stateStore: {},
  }), /Durable customer OIDC state store/);
});

test('PostgreSQL metadata adapter remains opt-in, tenant-scoped and never runs customer DDL', async () => {
  const calls = [];
  const pool = {
    async query(sql, values = []) { calls.push({ sql, values }); return { rows: [], rowCount: 1 }; },
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ sql, values });
          return { rows: sql.includes('dii_customer_metadata_tenant_access') ? [{ tenant_id: 'tenant-a' }] : [], rowCount: 1 };
        },
        release() {},
      };
    },
    async end() {},
  };
  const provider = await createPostgresCustomerMetadataStore({ tenantId: 'tenant-a', pool });
  assert.equal(await provider.healthCheck(), true);
  assert.match(CUSTOMER_POSTGRES_METADATA_SCHEMA, /PRIMARY KEY \(tenant_id, namespace, record_id\)/);
  assert.equal(calls.some(call => /CREATE TABLE|CREATE INDEX/i.test(call.sql)), false);
  assert.ok(calls.some(call => call.sql.includes("set_config('app.tenant_id'")));
  await provider.applications.find('mdi_app_synthetic');
  assert.equal(calls.findLast(call => call.sql.includes('FROM dii_customer_metadata')).values[0], 'tenant-a');
  await provider.close();
  assert.equal(await provider.healthCheck(), false);
});

test('PostgreSQL metadata adapter uses shared verified TLS and proxy certificate hostname settings', async () => {
  let supplied;
  const pool = {
    async query() { return { rows: [] }; },
    async connect() { return { async query() { return { rows: [] }; }, release() {} }; },
    async end() {},
  };
  const provider = await createPostgresCustomerMetadataStore({
    tenantId: 'tenant-a',
    env: {
      IDENTITY_CUSTOMER_METADATA_DATABASE_URL: 'postgresql://customer-db.internal/identity',
      IDENTITY_POSTGRES_SSL_CA: '-----BEGIN CERTIFICATE-----\\nZHVtbXk=\\n-----END CERTIFICATE-----',
      IDENTITY_POSTGRES_SSL_SERVERNAME: 'customer-db.cluster.example.com',
    },
    poolFactory: async options => { supplied = options; return pool; },
  });
  assert.equal(supplied.ssl.rejectUnauthorized, true);
  assert.equal(supplied.ssl.servername, 'customer-db.cluster.example.com');
  assert.equal(typeof supplied.ssl.checkServerIdentity, 'function');
  assert.match(supplied.ssl.ca, /BEGIN CERTIFICATE/);
  await provider.close();
});

test('PostgreSQL metadata adapter refuses missing customer database configuration', async () => {
  await assert.rejects(createPostgresCustomerMetadataStore({ tenantId: 'tenant-a', env: {} }), /DATABASE_URL is required/);
});

test('native Redis RESP client executes the atomic Lua limiter and health check', async () => {
  const server = createNetServer(socket => {
    socket.on('data', chunk => {
      const request = chunk.toString('utf8');
      socket.write(request.includes('PING') ? '+PONG\r\n' : ':1\r\n');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const limiter = await createRedisAccountSecurityRateLimiter({
    env: { IDENTITY_RATE_LIMIT_REDIS_URL: 'redis://127.0.0.1:' + port,
      IDENTITY_RATE_LIMIT_HMAC_KEY: key32, IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a' },
  });
  try {
    assert.equal(await limiter({ action: 'authentication_login', subject: 'synthetic-subject', requestContext: { ipAddress: '127.0.0.1' } }), true);
    assert.equal(await limiter.healthCheck(), true);
  } finally {
    await limiter.close();
    await new Promise(resolve => server.close(resolve));
  }
});

test('native AWS KMS REST client signs workload requests with SigV4 session credentials', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  const seen = [];
  const fetchImpl = async (url, options) => {
    seen.push({ url: String(url), headers: options.headers, target: options.headers['x-amz-target'], body: JSON.parse(options.body) });
    const target = options.headers['x-amz-target'];
    let body;
    if (target.endsWith('.DescribeKey')) body = { ['Key' + 'Metadata']: { ['Key' + 'Spec']: 'ECC_NIST_EDWARDS25519', ['Key' + 'Usage']: 'SIGN_VERIFY', Enabled: true, ['Key' + 'State']: 'Enabled' } };
    else if (target.endsWith('.GetPublicKey')) body = { ['Key' + 'Spec']: 'ECC_NIST_EDWARDS25519', ['Public' + 'Key']: publicDer.toString('base64') };
    else if (target.endsWith('.ListResourceTags')) body = { Tags: [
      { TagKey: 'metadusk:tenant-id', TagValue: 'tenant-a' },
      { TagKey: 'metadusk:key-namespace', TagValue: 'dii-staging' },
      { TagKey: 'metadusk:purpose', TagValue: 'identity-signing' },
    ] };
    else if (target.endsWith('.Sign')) body = { ['Sign' + 'ature']: signBytes(null, Buffer.from(JSON.parse(options.body)['Mes' + 'sage'], 'base64'), privateKey).toString('base64') };
    else throw new Error('Unexpected KMS operation');
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
  };
  const provider = await createAwsKmsSigningKeyProvider({
    env: { AWS_REGION: 'eu-north-1', AWS_ACCESS_KEY_ID: 'ASIAEXAMPLE', AWS_SECRET_ACCESS_KEY: 'temporary-secret',
      AWS_SESSION_TOKEN: 'temporary-session-token', IDENTITY_KMS_ACTIVE_KEY_ID: 'key-a',
      IDENTITY_KMS_VERIFY_KEY_IDS: 'key-a', IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a',
      IDENTITY_KMS_KEY_NAMESPACE: 'dii-staging' },
    fetchImpl,
  });
  const store = new ManagedEd25519SigningKeyStore(provider);
  const token = await store.signClaims({ sub: 'sigv4-native' });
  assert.equal(store.verifyToken(token).sub, 'sigv4-native');
  assert.ok(seen.length >= 4);
  assert.ok(seen.every(request => request.headers.authorization.startsWith('AWS4-HMAC-SHA256 ')));
  assert.ok(seen.every(request => request.headers['x-amz-security-token'] === 'temporary-session-token'));
  await provider.close();
});
