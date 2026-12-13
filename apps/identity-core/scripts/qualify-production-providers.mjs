import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { validateSelfHostedEnvironment } from './self-hosted-preflight.mjs';
import { createCustomerMetadataStore } from '../adapters/http-customer-metadata-store.mjs';
import { createAccountSecurityRateLimiter as createHttpAccountSecurityRateLimiter } from '../adapters/http-distributed-rate-limiter.mjs';
import { createPostgresAccountSecurityRateLimiter } from '../src/postgres-account-security-rate-limiter.mjs';
import { createPostgresCustomerMetadataStore } from '../src/postgres-customer-metadata-store.mjs';
import { createCustomerMetadataRegistries } from '../src/customer-metadata-store.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';
import { createCloudflareRemoteSigningKeyProvider } from '../src/cloudflare-remote-signing-provider.mjs';
import { ManagedEd25519SigningKeyStore } from '../src/managed-signing-key-store.mjs';

function add(checks, id, passed, detail) {
  checks.push(Object.freeze({ id, passed: passed === true, detail }));
}

async function runCheck(checks, id, detail, operation) {
  try { add(checks, id, await operation() === true, detail); }
  catch {
    add(checks, id, false, detail + ' Probe failed; sensitive values and provider errors were suppressed.');
  }
}

export async function qualifyProductionProviders({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const checks = [];
  const preflight = validateSelfHostedEnvironment(env, process.versions.node, 0, { allowUnapprovedQualification: true });
  add(checks, 'production-preflight', preflight.ok,
    preflight.ok ? 'Production environment and secret-backed configuration passed validation.' :
      'Production configuration is incomplete or unsafe: ' + preflight.errors.join(' '));
  if (!preflight.ok) return Object.freeze({ passed: false, checks: Object.freeze(checks) });
  if (env.NODE_ENV !== 'production' || env.IDENTITY_AUTHORITY !== 'customer') {
    add(checks, 'delegated-production-profile', false, 'Qualification requires the database-free delegated production profile.');
    return Object.freeze({ passed: false, checks: Object.freeze(checks) });
  }
  if (typeof fetchImpl !== 'function') {
    add(checks, 'network-transport', false, 'A Fetch API implementation is required.');
    return Object.freeze({ passed: false, checks: Object.freeze(checks) });
  }

  const tenantId = env.IDENTITY_CUSTOMER_TENANT_ID;
  let metadataProvider;
  let metadata;
  let oidc;
  let limiter;
  let signer;
  try {
    await runCheck(checks, 'customer-metadata-api',
      'Customer metadata API health and DII metadata-store contract passed.',
      async () => {
        metadataProvider = env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE === 'builtin:postgres'
          ? await createPostgresCustomerMetadataStore({ tenantId, env })
          : createCustomerMetadataStore({ env, fetchImpl });
        metadata = createCustomerMetadataRegistries({ provider: metadataProvider, tenantId });
        return metadata.healthCheck();
      });

    await runCheck(checks, 'customer-oidc-provider',
      'Customer OIDC discovery, issuer validation and JWKS health passed.',
      async () => {
        if (!metadata) return false;
        oidc = await createOidcAuthorizationCodeProvider({
          tenantId, env, stateStore: metadata.oidcLoginStateStore, fetchImpl,
        });
        return oidc.healthCheck();
      });

    await runCheck(checks, 'distributed-rate-limiter',
      'Distributed rate limiter health operation returned an affirmative response.',
      async () => {
        limiter = env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'builtin:postgres'
          ? await createPostgresAccountSecurityRateLimiter({ env })
          : env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'builtin:redis'
            ? await (await import('../src/redis-account-security-rate-limiter.mjs')).createRedisAccountSecurityRateLimiter({ env })
            : createHttpAccountSecurityRateLimiter({ env, fetchImpl });
        return limiter.healthCheck();
      });

    let signerHealthy = false;
    await runCheck(checks, 'cloudflare-remote-signer',
      'Remote signer authentication, active key and configured key-set agreement passed.',
      async () => {
        signer = createCloudflareRemoteSigningKeyProvider({ env, fetchImpl });
        signerHealthy = await signer.healthCheck();
        return signerHealthy;
      });

    await runCheck(checks, 'signing-round-trip',
      'Synthetic Ed25519 signing and local signature verification passed.',
      async () => {
        if (!signerHealthy) return false;
        const store = new ManagedEd25519SigningKeyStore(signer);
        const now = Math.floor(Date.now() / 1000);
        const token = await store.signClaims({
          iss: env.IDENTITY_ISSUER,
          sub: 'mdi-production-provider-qualification',
          aud: 'mdi-internal-qualification',
          iat: now,
          exp: now + 60,
          jti: 'mdi-production-provider-qualification',
        });
        const verified = store.verifyToken(token);
        return Boolean(verified) &&
          verified.sub === 'mdi-production-provider-qualification' &&
          verified.aud === 'mdi-internal-qualification';
      });
  } finally {
    for (const provider of [oidc, metadata, metadataProvider, limiter, signer]) {
      if (typeof provider?.close === 'function') {
        try { await provider.close(); } catch {}
      }
    }
  }
  return Object.freeze({
    passed: checks.length > 0 && checks.every(check => check.passed),
    checks: Object.freeze(checks),
  });
}

async function main() {
  const report = await qualifyProductionProviders();
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (!report.passed) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(() => {
    process.stderr.write('DII production provider qualification failed. Sensitive values and provider errors were suppressed.\n');
    process.exitCode = 1;
  });
}
