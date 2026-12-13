import { validateSelfHostedEnvironment } from './self-hosted-preflight.mjs';
import { createCustomerMetadataStore } from '../adapters/http-customer-metadata-store.mjs';
import { createAccountSecurityRateLimiter } from '../adapters/http-distributed-rate-limiter.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';
import { createCloudflareRemoteSigningKeyProvider } from '../src/cloudflare-remote-signing-provider.mjs';
import { ManagedEd25519SigningKeyStore } from '../src/managed-signing-key-store.mjs';

function add(checks, id, passed, detail) {
  checks.push(Object.freeze({ id, passed: passed === true, detail }));
}

export async function qualifyProductionProviders({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const checks = [];
  const preflight = validateSelfHostedEnvironment(env);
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

  let metadata;
  let oidc;
  let limiter;
  let signer;
  try {
    const tenantId = env.IDENTITY_CUSTOMER_TENANT_ID;
    metadata = createCustomerMetadataStore({ env, fetchImpl });
    const metadataHealthy = await metadata.healthCheck({ tenantId });
    add(checks, 'customer-metadata-api', metadataHealthy,
      'Customer metadata API health contract passed for the configured tenant.');

    oidc = await createOidcAuthorizationCodeProvider({
      tenantId, env, stateStore: metadata.oidcLoginStateStore, fetchImpl,
    });
    const oidcHealthy = await oidc.healthCheck();
    add(checks, 'customer-oidc-provider', oidcHealthy,
      'Customer OIDC JWKS endpoint is reachable and publishes a non-empty key set.');

    limiter = createAccountSecurityRateLimiter({ env, fetchImpl });
    const limiterHealthy = await limiter.healthCheck();
    add(checks, 'distributed-rate-limiter', limiterHealthy,
      'Distributed rate limiter health operation returned an affirmative response.');

    signer = createCloudflareRemoteSigningKeyProvider({ env, fetchImpl });
    const signerHealthy = await signer.healthCheck();
    add(checks, 'cloudflare-remote-signer', signerHealthy,
      'Remote signer authentication, active key and configured key-set agreement passed.');

    if (signerHealthy) {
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
      add(checks, 'signing-round-trip', Boolean(verified) &&
        verified.sub === 'mdi-production-provider-qualification' &&
        verified.aud === 'mdi-internal-qualification',
      'Synthetic Ed25519 signing and local signature verification passed.');
    } else {
      add(checks, 'signing-round-trip', false, 'Skipped because remote signer health did not pass.');
    }
  } catch {
    add(checks, 'provider-qualification-execution', false,
      'A provider qualification probe failed; sensitive values and raw provider errors were suppressed.');
  } finally {
    for (const provider of [oidc, metadata, signer]) {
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

if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href) {
  main().catch(() => {
    process.stderr.write('DII production provider qualification failed. Sensitive values and provider errors were suppressed.\n');
    process.exitCode = 1;
  });
}
