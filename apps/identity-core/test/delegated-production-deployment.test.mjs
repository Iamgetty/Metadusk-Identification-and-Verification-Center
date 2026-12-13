import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const envPath = new URL('../deploy/production/identity.env.example', import.meta.url);
const composePath = new URL('../deploy/docker-compose.delegated-production.yml', import.meta.url);
const preflightPath = new URL('../deploy/production/preflight-dii-delegated-production.sh', import.meta.url);

test('DII delegated production environment is database-free and selects qualified provider adapters', async () => {
  const source = await readFile(envPath, 'utf8');
  for (const entry of [
    'NODE_ENV=production',
    'IDENTITY_RUNTIME_PROFILE=delegated-production',
    'IDENTITY_AUTHORITY=customer',
    'IDENTITY_PERSISTENCE=memory',
    'IDENTITY_AUTO_MIGRATE=false',
    'IDENTITY_SELF_HOSTED_NETWORK_MODE=systemd',
    'HOST=127.0.0.1',
    'IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc',
    'IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:remote-http',
    'IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:cloudflare-remote',
    'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:redis',
    'IDENTITY_RATE_LIMIT_TENANT_ID=replace-with-customer-tenant-id',
  ]) assert.ok(source.includes(entry), 'missing provider runtime setting: ' + entry);

  for (const variable of [
    'DATABASE_URL',
    'IDENTITY_DATABASE_URL',
    'IDENTITY_CUSTOMER_DATABASE_URL',
    'TRADEMATE_IDENTITY_DATABASE_URL',
  ]) {
    assert.match(source, new RegExp('^# ' + variable + '$', 'm'));
    assert.doesNotMatch(source, new RegExp('^' + variable + '=', 'm'));
  }
  assert.match(source, /PR #229/);
});

test('DII delegated production Compose publishes no API port and uses a separate token-file connector', async () => {
  const source = await readFile(composePath, 'utf8');
  assert.match(source, /metadusk-dii-identity-production/);
  assert.match(source, /metadusk-dii-production-cloudflared/);
  assert.match(source, /network_mode: host/);
  assert.match(source, /HOST: 127\.0\.0\.1/);
  assert.match(source, /--token-file/);
  assert.match(source, /cloudflare\/cloudflared@sha256:/);
  assert.doesNotMatch(source, /^\s+ports:/m);
  assert.doesNotMatch(source, /internal:\s*true/);
  assert.equal((source.match(/network_mode: host/g) ?? []).length, 2);
  assert.doesNotMatch(source, /postgres|mailpit|trademate|mts-/i);
});

test('deployment preflight verifies provider placeholders, tenant parity and TLS without printing values', async () => {
  const source = await readFile(preflightPath, 'utf8');
  assert.match(source, /IDENTITY_CUSTOMER_METADATA_API_URL/);
  assert.match(source, /IDENTITY_SIGNER_URL/);
  assert.match(source, /IDENTITY_RATE_LIMIT_TENANT_ID/);
  assert.match(source, /rediss:\/\//);
  assert.match(source, /template placeholder/);
  assert.match(source, /No containers were started or changed/);
  assert.doesNotMatch(source, /echo "\$value"/);
});
