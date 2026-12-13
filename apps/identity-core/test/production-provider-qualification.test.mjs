import test from 'node:test';
import assert from 'node:assert/strict';
import { qualifyProductionProviders } from '../scripts/qualify-production-providers.mjs';

test('production provider qualification fails closed on placeholder configuration without network calls', async () => {
  let calls = 0;
  const report = await qualifyProductionProviders({
    env: {
      NODE_ENV: 'production',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PRODUCTION_RELEASE_APPROVED: 'false',
      IDENTITY_PRODUCTION_RELEASE_ID: 'replace-with-approved-release-id',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_AUTO_MIGRATE: 'false',
      IDENTITY_CUSTOMER_TENANT_ID: 'replace-with-tenant-id',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: 'builtin:oidc',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '/app/adapters/http-customer-metadata-store.mjs',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: 'builtin:cloudflare-remote',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '/app/adapters/http-distributed-rate-limiter.mjs',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'true',
      IDENTITY_SELF_HOSTED_NETWORK_MODE: 'container',
      HOST: '0.0.0.0',
      IDENTITY_ISSUER: 'https://dii.example.test',
      IDENTITY_TOKEN_AUDIENCES: 'example-api',
      IDENTITY_OIDC_ISSUER: 'https://idp.example.test',
      IDENTITY_OIDC_REDIRECT_URI: 'https://dii.example.test/auth/oidc/callback',
      IDENTITY_OIDC_CLIENT_ID: 'placeholder-client',
      IDENTITY_OIDC_CLIENT_SECRET: 'inject-from-secret-manager',
      IDENTITY_OIDC_SESSION_ENCRYPTION_KEY: 'replace-me',
      IDENTITY_CUSTOMER_METADATA_API_URL: 'https://customer-metadata-api.example.com',
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: 'inject-from-aws-secrets-manager-secret',
      IDENTITY_DISTRIBUTED_RATE_LIMITER_URL: 'https://rate-limiter.example.com/v1/check',
      IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN: 'inject-from-aws-secrets-manager-secret',
      IDENTITY_SIGNER_URL: 'https://metadusk-dii-signer.metadusk.workers.dev',
      IDENTITY_SIGNER_SHARED_SECRET: 'inject-from-aws-secrets-manager-secret',
      IDENTITY_SIGNING_PUBLIC_KEYS_JSON: '{"activeKid":"replace-me","keys":[]}',
    },
    fetchImpl: async () => { calls++; throw new Error('must not call'); },
  });
  assert.equal(report.passed, false);
  assert.equal(calls, 0);
  assert.equal(report.checks[0].id, 'production-preflight');
  assert.equal(report.checks[0].passed, false);
  assert.equal(JSON.stringify(report).includes('inject-from-aws-secrets-manager-secret'), false);
});
