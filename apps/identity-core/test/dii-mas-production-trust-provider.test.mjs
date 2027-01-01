import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import {
  createDiiMasRegistrationTrustProvider,
  createDiiMasAuthorizationTrustProvider,
} from '../deploy/providers/mas-dii-production-trust-provider.mjs';

test('MAS registration trust provider refuses to start without an explicit production region', async () => {
  await assert.rejects(
    createDiiMasRegistrationTrustProvider({ env: {} }),
    /AWS_REGION is required/,
  );
});

test('MAS authorization trust provider refuses to start outside eu-north-1', async () => {
  await assert.rejects(
    createDiiMasAuthorizationTrustProvider({ env: { AWS_REGION: 'us-east-1' } }),
    /restricted to eu-north-1/,
  );
});

test('MAS-DII provider keeps the RFC 9421 key ID separate from the AWS KMS key ID', async () => {
  const source = await readFile(resolve(import.meta.dirname, '../deploy/providers/mas-dii-production-trust-provider.mjs'), 'utf8');
  assert.match(source, /RESPONSE_SIGNING_KEY_ID = 'dii-mas-response-ed25519-v1'/);
  assert.match(source, /RESPONSE_KMS_KEY_ID = '08ba7bb6-7279-44b0-83d3-2c90d479c9ca'/);
  assert.doesNotMatch(source, /\bRESPONSE_KEY_ID\b/);
});

test('MAS authorization trust provider exposes the approved decision window policy', async () => {
  const source = await readFile(resolve(import.meta.dirname, '../deploy/providers/mas-dii-production-trust-provider.mjs'), 'utf8');
  assert.match(source, /createDecisionWindow:\s*\(\{\s*now:\s*current\s*\}\)\s*=>/);
  assert.match(source, /shared\.policy\.decisionValiditySeconds/);
});

test('first-party production Compose mounts the trust module at its import-safe path and mounts mTLS material', async () => {
  const compose = await readFile(resolve(import.meta.dirname, '../deploy/docker-compose.first-party-production.yml'), 'utf8');
  assert.match(compose, /IDENTITY_MAS_REGISTRATION_TRUST_MODULE:\s*\/app\/deploy\/providers\/mas-dii-production-trust-provider\.mjs/);
  assert.match(compose, /IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE:\s*\/app\/deploy\/providers\/mas-dii-production-trust-provider\.mjs/);
  assert.match(compose, /\/etc\/metadusk-dii\/providers:\/app\/deploy\/providers:ro/);
  assert.match(compose, /\/etc\/metadusk-dii\/mtls:\/run\/metadusk-dii\/mtls:ro/);
});

test('first-party production Compose pins the approved DII tenant, MAS authority and certificate identity', async () => {
  const compose = await readFile(resolve(import.meta.dirname, '../deploy/docker-compose.first-party-production.yml'), 'utf8');
  assert.match(compose, /IDENTITY_DII_STATE_AUTHORITY_TENANT_ID:\s*metadusk-first-party/);
  assert.match(compose, /IDENTITY_MAS_AUTHORITY_ID:\s*metadusk-mas/);
  assert.match(compose, /AWS_REGION:\s*eu-north-1/);
  assert.match(compose, /DII_MAS_TLS_PRIVATE_KEY_FILE:\s*\/run\/metadusk-dii\/mtls\/dii-server-key\.pem/);
  assert.match(compose, /DII_MAS_CLIENT_CERT_SHA256:\s*AF9C77FF61C83288CAD269BBD5D413AC0823BA4CF132C15C0991FD33480DDF70/);
  assert.match(compose, /IDENTITY_MAS_REQUEST_KEY_ID:\s*mas-dii-request-ed25519-v1/);
  assert.match(compose, /IDENTITY_MAS_REQUEST_KEY_ALGORITHM:\s*ED25519_SHA_512/);
});

test('first-party production Compose pins the exact private MAS listener authorities from the MAS production contract', async () => {
  const compose = await readFile(resolve(import.meta.dirname, '../deploy/docker-compose.first-party-production.yml'), 'utf8');
  assert.match(compose, /DII_MAS_REGISTRATION_AUTHORITY:\s*"10\.80\.1\.64:8790"/);
  assert.match(compose, /DII_MAS_AUTHORIZATION_AUTHORITY:\s*"10\.80\.1\.64:8791"/);
});

test('DII freshness limits stay within the MAS production contract and response signatures expire within request freshness', async () => {
  const source = await readFile(resolve(import.meta.dirname, '../deploy/providers/mas-dii-production-trust-provider.mjs'), 'utf8');
  assert.match(source, /maxAgeSeconds > 60/);
  assert.match(source, /maxFutureSkewSeconds > 5/);
  assert.match(source, /responseValiditySeconds > maxAgeSeconds/);
  assert.match(source, /decisionValiditySeconds > 300/);
});
