import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const path = new URL('../deploy/identity-delegated-production.env.example', import.meta.url);

test('delegated production template selects customer authority and forbids DII database configuration', async () => {
  const source = await readFile(path, 'utf8');
  for (const entry of [
    'NODE_ENV=production',
    'IDENTITY_RUNTIME_PROFILE=delegated-production',
    'IDENTITY_AUTHORITY=customer',
    'IDENTITY_PERSISTENCE=memory',
    'IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc',
    'IDENTITY_CUSTOMER_METADATA_STORE_MODULE=/app/adapters/http-customer-metadata-store.mjs',
    'IDENTITY_CUSTOMER_METADATA_API_URL=https://replace-with-customer-metadata-api',
    'IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:cloudflare-remote',
    'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=/app/adapters/http-distributed-rate-limiter.mjs',
    'IDENTITY_DISTRIBUTED_RATE_LIMITER_URL=https://replace-with-customer-rate-limiter',
    'IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN=inject-from-secret-manager',
    'IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true',
  ]) assert.ok(source.includes(entry), 'missing required delegated-production setting: ' + entry);

  assert.doesNotMatch(source, /^IDENTITY_REDIS_URL=/m);
  for (const name of [
    'DATABASE_URL',
    'IDENTITY_DATABASE_URL',
    'IDENTITY_CUSTOMER_DATABASE_URL',
  ]) {
    assert.doesNotMatch(source, new RegExp('^' + name + '=', 'm'), name + ' must not be configured');
  }
  assert.match(source, /^# DATABASE_URL$/m);
  assert.match(source, /^# IDENTITY_CUSTOMER_DATABASE_URL$/m);
});

test('delegated production template contains placeholders rather than deployable secrets', async () => {
  const source = await readFile(path, 'utf8');
  for (const placeholder of [
    'inject-from-secret-manager',
    'inject-32-byte-base64url-key',
    'inject-public-only-ed25519-jwks-json',
    'replace-with-client-id',
    'replace-with-customer-tenant-id',
  ]) assert.ok(source.includes(placeholder));
  assert.doesNotMatch(source, /(?:sk_live_|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)/);
});
