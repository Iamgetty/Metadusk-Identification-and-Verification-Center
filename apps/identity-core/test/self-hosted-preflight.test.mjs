import test from 'node:test';
import assert from 'node:assert/strict';
import { resolve, join } from 'node:path';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { validateSelfHostedEnvironment } from '../scripts/self-hosted-preflight.mjs';

const root = resolve(new URL('..', import.meta.url).pathname);
const provider = resolve(root, 'src/customer-identity-provider.mjs');
const databaseAuth = resolve(root, 'src/customer-database-authentication.mjs');
const metadata = resolve(root, 'src/customer-metadata-store.mjs');
const signing = resolve(root, 'src/managed-signing-key-store.mjs');
const limiter = resolve(root, 'src/runtime-readiness.mjs');
const trustedOwnerUid = process.getuid?.() ?? 0;
const validate = (env, version = '24.0.0') => validateSelfHostedEnvironment(env, version, trustedOwnerUid);

function validEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '127.0.0.1',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'systemd',
    IDENTITY_ISSUER: 'https://identity.customer.example',
    IDENTITY_TOKEN_AUDIENCES: 'https://api.customer.example',
    IDENTITY_PERSISTENCE: 'memory',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_CUSTOMER_TENANT_ID: 'tenant-a',
    IDENTITY_CUSTOMER_PROVIDER_MODULE: provider,
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: metadata,
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: signing,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: limiter,
    ...overrides,
  };
}

test('self-hosted preflight accepts complete delegated systemd staging configuration', () => {
  assert.deepEqual(validate(validEnvironment(), '24.0.0'), { ok: true, errors: [] });
});

test('self-hosted preflight accepts the customer-database authentication mode', () => {
  const env = validEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
    IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: databaseAuth,
  });
  assert.deepEqual(validate(env, '24.0.0'), { ok: true, errors: [] });
});

test('self-hosted preflight accepts the built-in customer OIDC adapter', () => {
  const result = validate(validEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
    IDENTITY_OIDC_ISSUER: 'https://idp.customer.test',
    IDENTITY_OIDC_CLIENT_ID: 'dii-client',
    IDENTITY_OIDC_CLIENT_SECRET: 'synthetic-client-secret',
    IDENTITY_OIDC_REDIRECT_URI: 'https://identity.customer.test/auth/oidc/callback',
    IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 8).toString('base64url'),
  }), '24.0.0');
  assert.deepEqual(result, { ok: true, errors: [] });
});

test('self-hosted preflight rejects configuring both or neither authentication mode', () => {
  const both = validate(validEnvironment({ IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: databaseAuth }), '24.0.0');
  assert.ok(both.errors.some(error => error.includes('exactly one customer authentication module')));
  const neither = validate(validEnvironment({ IDENTITY_CUSTOMER_PROVIDER_MODULE: '' }), '24.0.0');
  assert.ok(neither.errors.some(error => error.includes('exactly one customer authentication module')));
});

test('delegated production preflight requires explicit release identity and approval', () => {
  const missing = validate(validEnvironment({ NODE_ENV: 'production' }), '24.0.0');
  assert.ok(missing.errors.some(error => error.includes('IDENTITY_PRODUCTION_RELEASE_APPROVED')));
  assert.ok(missing.errors.some(error => error.includes('IDENTITY_PRODUCTION_RELEASE_ID')));
  const approved = validate(validEnvironment({
    NODE_ENV: 'production',
    IDENTITY_PRODUCTION_RELEASE_APPROVED: 'true',
    IDENTITY_PRODUCTION_RELEASE_ID: 'dii-prod-release-2026-12',
  }), '24.0.0');
  assert.deepEqual(approved, { ok: true, errors: [] });
});

test('delegated production preflight rejects first-party authority and database configuration', () => {
  const result = validate(validEnvironment({
    NODE_ENV: 'production',
    IDENTITY_PRODUCTION_RELEASE_APPROVED: 'true',
    IDENTITY_PRODUCTION_RELEASE_ID: 'dii-prod-release-2026-12',
    IDENTITY_AUTHORITY: 'metadusk',
    DATABASE_URL: 'postgresql://invalid',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('Set NODE_ENV=staging for the first-party staging profile')));
  assert.ok(result.errors.some(error => error.includes('First-party Metadusk staging requires IDENTITY_PERSISTENCE=postgres')));
});

test('self-hosted preflight requires absolute provider paths and all delegated adapters', () => {
  const result = validate(validEnvironment({
    IDENTITY_CUSTOMER_PROVIDER_MODULE: './provider.mjs',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('absolute path')));
  assert.ok(result.errors.some(error => error.includes('IDENTITY_CUSTOMER_METADATA_STORE_MODULE')));
});

test('self-hosted preflight rejects weak runtime and persistence configuration', () => {
  const result = validate(validEnvironment({
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_AUTO_MIGRATE: 'true',
    IDENTITY_ISSUER: 'http://identity.customer.example',
    IDENTITY_TOKEN_AUDIENCES: '',
    PORT: '70000',
  }), '20.0.0');
  assert.ok(result.errors.length >= 6);
});

test('self-hosted preflight rejects missing provider module paths', () => {
  const result = validate(validEnvironment({
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '/does/not/exist.mjs',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_SIGNING_KEY_PROVIDER_MODULE')));
});

test('self-hosted preflight rejects writable provider modules and directories', () => {
  const directory = mkdtempSync(join(tmpdir(), 'mdi-preflight-'));
  const modulePath = join(directory, 'provider.mjs');
  try {
    writeFileSync(modulePath, 'export default {};');
    chmodSync(modulePath, 0o666);
    const result = validate(validEnvironment({
      IDENTITY_CUSTOMER_PROVIDER_MODULE: modulePath,
    }), '24.0.0');
    assert.ok(result.errors.some(error => error.includes('group-writable or world-writable')));
    assert.ok(result.errors.some(error => error.includes('directories')));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('self-hosted preflight requires explicit dependency health checks', () => {
  const result = validate(validEnvironment({
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK')));
});

test('systemd profile rejects non-loopback listener addresses', () => {
  const result = validate(validEnvironment({ HOST: '0.0.0.0' }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('loopback')));
});

test('container profile allows wildcard bind only with explicit container network mode', () => {
  const valid = validate(validEnvironment({
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
  }), '24.0.0');
  assert.deepEqual(valid, { ok: true, errors: [] });
  const invalid = validate(validEnvironment({
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'systemd',
  }), '24.0.0');
  assert.ok(invalid.errors.some(error => error.includes('loopback')));
});


test('self-hosted preflight rejects provider modules not owned by root or trusted deployment account', () => {
  const result = validateSelfHostedEnvironment(validEnvironment(), '24.0.0', trustedOwnerUid + 1);
  assert.ok(result.errors.some(error => error.includes('owned by root or the trusted deployment account')));
});

const firstPartySigning = resolve(root, 'deploy/staging/signing-key-provider.mjs');
const firstPartyLimiter = resolve(root, 'deploy/staging/account-security-rate-limiter.mjs');
const firstPartyEmail = resolve(root, 'src/cloudflare-email-delivery-provider.mjs');

function validMetaduskEnvironment(overrides = {}) {
  return {
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_AUTHORITY: 'metadusk',
    IDENTITY_ISSUER: 'https://identity.staging.example',
    IDENTITY_TOKEN_AUDIENCES: 'metadusk-platform',
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_AUTO_MIGRATE: 'true',
    IDENTITY_DATABASE_OWNER: 'metadusk',
    DATABASE_URL: 'postgresql://dii_staging:synthetic@identity-db:5432/metadusk_identity',
    IDENTITY_MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
    IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE: '/var/lib/metadusk-identity/signing-key.pem',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: firstPartySigning,
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: firstPartyLimiter,
    IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: firstPartyEmail,
    ...overrides,
  };
}

test('first-party Metadusk staging preflight accepts its own PostgreSQL runtime profile', () => {
  assert.deepEqual(validate(validMetaduskEnvironment(), '24.0.0'), { ok: true, errors: [] });
});

test('first-party Metadusk staging preflight rejects unsafe migration and local secret configuration', () => {
  const result = validate(validMetaduskEnvironment({
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_MFA_ENCRYPTION_KEY: 'not-a-key',
    IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE: 'relative/key.pem',
  }), '24.0.0');
  assert.ok(result.errors.some(error => error.includes('IDENTITY_AUTO_MIGRATE')));
  assert.ok(result.errors.some(error => error.includes('canonical 32-byte base64url')));
  assert.ok(result.errors.some(error => error.includes('absolute protected file path')));
});

test('first-party durable Metadusk staging preflight delegates to the durable configuration validator', () => {
  const result = validate({
    NODE_ENV: 'staging',
    PORT: '8788',
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
    IDENTITY_AUTHORITY: 'metadusk',
    IDENTITY_ISSUER: 'https://identity.staging.example',
    IDENTITY_TOKEN_AUDIENCES: 'metadusk-platform',
    IDENTITY_STAGING_DURABLE: 'true',
    IDENTITY_PERSISTENCE: 'postgres',
    IDENTITY_DATABASE_OWNER: 'customer',
    IDENTITY_CUSTOMER_DATABASE_URL: 'postgresql://dii_runtime:synthetic@db.customer.test:5432/dii_identity',
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:aws-kms',
    IDENTITY_KMS_TENANT_ID: 'metadusk-dii-staging',
    AWS_REGION: 'eu-north-1',
    IDENTITY_KMS_KEY_NAMESPACE: 'dii-staging',
    IDENTITY_KMS_ACTIVE_KEY_ID: 'key-active',
    IDENTITY_KMS_VERIFY_KEY_IDS: 'key-active,key-previous',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: 'builtin:postgres',
    IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: 'builtin:cloudflare-relay',
    IDENTITY_EMAIL_RELAY_URL: 'https://relay.example.test/send',
    IDENTITY_AWS_WORKLOAD_ISSUER: 'https://identity.example.test/aws-email-oidc',
    IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: '/run/secrets/aws-workload-signing-key.pem',
    IDENTITY_AWS_WORKLOAD_ACCESS_AUD: Buffer.alloc(32, 9).toString('hex'),
    IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://identity.example.test/aws-email-oidc/token',
    IDENTITY_MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64url'),
  }, '24.0.0');
  assert.deepEqual(result, { ok: true, errors: [] });
});

test('provider qualification can run before release approval without weakening runtime preflight', () => {
  const providerConfig = validEnvironment({
    NODE_ENV: 'production',
    HOST: '0.0.0.0',
    IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
    IDENTITY_ISSUER: 'https://metadusk-identity.metadusk.workers.dev',
    IDENTITY_TOKEN_AUDIENCES: 'customer-api',
    IDENTITY_CUSTOMER_TENANT_ID: 'customer-tenant-01',
    IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
    IDENTITY_CUSTOMER_METADATA_STORE_MODULE: metadata,
    IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
    IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: limiter,
    IDENTITY_PERSISTENCE: 'memory',
    IDENTITY_AUTO_MIGRATE: 'false',
    IDENTITY_OIDC_ISSUER: 'https://idp.customer-domain.com',
    IDENTITY_OIDC_CLIENT_ID: 'dii-customer-client',
    IDENTITY_OIDC_CLIENT_SECRET: 'synthetic-customer-client-secret',
    IDENTITY_OIDC_REDIRECT_URI: 'https://metadusk-identity.metadusk.workers.dev/auth/oidc/callback',
    IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 9).toString('base64url'),
    IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer-domain.com',
    IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'm'.repeat(48),
    IDENTITY_DISTRIBUTED_RATE_LIMITER_URL: 'https://limits.customer-domain.com/v1/check',
    IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN: 'l'.repeat(48),
    IDENTITY_SIGNER_URL: 'https://metadusk-dii-signer.metadusk.workers.dev',
    IDENTITY_SIGNER_SHARED_SECRET: 's'.repeat(48),
    IDENTITY_SIGNING_PUBLIC_KEYS_JSON: JSON.stringify({
      activeKid: 'signing-key-01',
      keys: [{ kid: 'signing-key-01', publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) } }],
    }),
  });
  const normal = validate(providerConfig, '24.0.0');
  assert.ok(normal.errors.some(error => error.includes('IDENTITY_PRODUCTION_RELEASE_APPROVED')));
  assert.deepEqual(
    validateSelfHostedEnvironment(providerConfig, '24.0.0', trustedOwnerUid, { allowUnapprovedQualification: true }),
    { ok: true, errors: [] },
  );
});
