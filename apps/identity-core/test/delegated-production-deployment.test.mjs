import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const envPath = new URL('../deploy/production/identity.env.example', import.meta.url);
const composePath = new URL('../deploy/docker-compose.delegated-production.yml', import.meta.url);
const preflightPath = new URL('../deploy/production/preflight-dii-delegated-production.sh', import.meta.url);

test('DII delegated production selects TradeMate-owned PostgreSQL adapters without a DII database or Redis', async () => {
  const source = await readFile(envPath, 'utf8');
  for (const entry of [
    'NODE_ENV=production',
    'IDENTITY_RUNTIME_PROFILE=delegated-production',
    'IDENTITY_AUTHORITY=customer',
    'IDENTITY_PERSISTENCE=memory',
    'IDENTITY_AUTO_MIGRATE=false',
    'IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE=/app/adapters/trademate-customer-database-auth.mjs',
    'IDENTITY_CUSTOMER_METADATA_STORE_MODULE=/app/src/trademate-postgres-metadata-store.mjs',
    'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=/app/src/trademate-postgres-rate-limiter.mjs',
    'TRADEMATE_IDENTITY_PGSSLMODE=verify-full',
    'TRADEMATE_IDENTITY_PGSSLROOTCERT=/run/secrets/trademate-postgres-ca.pem',
    'IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:cloudflare-remote',
  ]) assert.ok(source.includes(entry), 'missing TradeMate delegated setting: ' + entry);

  for (const variable of ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL']) {
    assert.match(source, new RegExp('^# ' + variable + '$', 'm'));
    assert.doesNotMatch(source, new RegExp('^' + variable + '=', 'm'));
  }
  assert.doesNotMatch(source, /^IDENTITY_CUSTOMER_PROVIDER_MODULE=/m);
  assert.doesNotMatch(source, /^IDENTITY_CUSTOMER_METADATA_API_URL=/m);
  assert.doesNotMatch(source, /^IDENTITY_RATE_LIMIT_REDIS_URL=/m);
  assert.match(source, /TRADEMATE_IDENTITY_DATABASE_URL=postgresql:\/\//);
  assert.match(source, /TRADEMATE_IDENTITY_DATABASE_URL=postgresql:\/\/customer-postgres\\.invalid:5432\/trademate/);
  assert.doesNotMatch(source, /postgresql:\/\/[^@\\s]+:[^@\\s]+@/);
  assert.match(source, /PR #229/);
});

test('DII delegated production Compose publishes no API port and uses a separate token-file connector', async () => {
  const source = await readFile(composePath, 'utf8');
  assert.match(source, /metadusk-dii-identity-production/);
  assert.match(source, /metadusk-dii-production-cloudflared/);
  assert.match(source, /network_mode: host/);
  assert.match(source, /HOST: 127\.0\.0\.1/);
  assert.match(source, /--token-file/);
  assert.match(source, /trademate-postgres-ca.pem/);
  assert.match(source, /cloudflare\/cloudflared@sha256:/);
  assert.doesNotMatch(source, /^\s+ports:/m);
  assert.doesNotMatch(source, /internal:\s*true/);
  assert.equal((source.match(/network_mode: host/g) ?? []).length, 2);
  assert.doesNotMatch(source, /^\s{2}(?:postgres|mailpit|trademate|mts-[A-Za-z0-9_-]*):/im);
});

test('deployment preflight verifies TradeMate PostgreSQL TLS, keys and database boundary without printing values', async () => {
  const source = await readFile(preflightPath, 'utf8');
  assert.match(source, /IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE/);
  assert.match(source, /trademate-postgres-metadata-store/);
  assert.match(source, /trademate-postgres-rate-limiter/);
  assert.match(source, /TRADEMATE_IDENTITY_PGSSLMODE=verify-full/);
  assert.match(source, /TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY/);
  assert.match(source, /DII-owned database connection variable must be absent/);
  assert.match(source, /No containers were started or changed/);
  assert.doesNotMatch(source, /echo "\$value"/);
});
