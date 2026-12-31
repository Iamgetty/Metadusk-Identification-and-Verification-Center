import { loadTrustedOperatorModule } from './trusted-operator-module.mjs';
import { isIP } from 'node:net';
import { InMemoryIdentityRepository } from './identity-repository.mjs';
import { IdentityService } from './identity-service.mjs';
import { InMemorySessionService } from './session-service.mjs';
import { AuthenticationService } from './authentication-service.mjs';
import { InMemoryApplicationRegistry } from './application-registry.mjs';
import { InMemoryOrganisationRegistry } from './organisation-registry.mjs';
import { OrganisationService } from './organisation-service.mjs';
import { InMemoryServiceIdentityRegistry } from './service-identity-registry.mjs';
import { AuthorizationService } from './authorization-service.mjs';
import { createIdentityHttpServer } from './http-server.mjs';
import { Ed25519SigningKeyStore } from './oauth-signing-keys.mjs';
import { ManagedEd25519SigningKeyStore } from './managed-signing-key-store.mjs';
import { createNativeIdentityProvider } from './native-identity-provider.mjs';
import { createAwsWorkloadOidc } from './aws-workload-oidc.mjs';
import { InMemoryFederationRegistry, ProductFederationService } from './product-federation.mjs';
import { createPostgresPool, createPostgresPersistence } from './postgres-persistence.mjs';
import { assertLeastPrivilegeRuntimeRole } from './postgres-runtime-role.mjs';
import { migrate, verifyMigrations } from './migrations.mjs';
import { createCustomerIdentityServices } from './customer-identity-provider.mjs';
import { createCustomerDatabaseAuthenticationServices } from './customer-database-authentication.mjs';
import { createCustomerAccountSecurityServices } from './customer-account-security.mjs';
import { createCustomerAccountDeletionServices } from './customer-account-deletion.mjs';
import { createFirstPartyAccountSecurityService } from './first-party-account-security.mjs';
import { loadFirstPartyAccountSecurityProvider } from './first-party-account-security-provider-loader.mjs';
import { createCustomerMetadataRegistries } from './customer-metadata-store.mjs';
import { createRuntimeReadinessCheck } from './runtime-readiness.mjs';
import { createGracefulShutdown, safeStartupErrorCode } from './runtime-lifecycle.mjs';
import { configureHttpServerPolicy } from './http-runtime-policy.mjs';
import { validateSelfHostedEnvironment } from '../scripts/self-hosted-preflight.mjs';
import { assertProductionStorageBoundary } from './production-storage-boundary.mjs';
import { createEphemeralAccountSecurityRateLimiter } from './ephemeral-account-security-rate-limiter.mjs';
import { createRuntimeCapabilityDocument, resolveRuntimeStorageMode } from './runtime-capabilities.mjs';
import { requireFirstPartyMasAuthority } from './first-party-mas-authority-preflight.mjs';
import { resolveCredentialAuthorityBoundary } from './credential-authority-boundary.mjs';
import { DiiMasSubjectResolutionService } from './dii-mas-subject-resolution-service.mjs';
import { createDiiFirstPartyStateAuthorityRuntime } from './dii-first-party-state-authority-runtime.mjs';
import { createDiiFirstPartyStandaloneRuntime, closeDiiFirstPartyStartupDependencies } from './dii-first-party-standalone-runtime.mjs';

async function loadCustomerIdentityServices(metadataStore = null) {
  const modulePath = process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE;
  if (!modulePath) return null;
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  if (!tenantId) throw new Error('IDENTITY_CUSTOMER_TENANT_ID is required when a customer provider module is configured.');
  const loaded = modulePath === 'builtin:oidc'
    ? await import('./oidc-authorization-code-provider.mjs')
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_CUSTOMER_PROVIDER_MODULE');
  const factory = modulePath === 'builtin:oidc'
    ? loaded.createOidcAuthorizationCodeProvider
    : loaded.createCustomerIdentityProvider ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('Customer provider module must export createCustomerIdentityProvider().');
  }
  const provider = await factory({ tenantId, env: process.env, stateStore: metadataStore?.oidcLoginStateStore });
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true' && typeof provider.healthCheck !== 'function') {
    throw new Error('Self-hosted profile requires customer identity provider healthCheck().');
  }
  const accountSecurityService = createCustomerAccountSecurityServices({ provider, tenantId });
  const accountDeletionService = createCustomerAccountDeletionServices({ provider, tenantId });
  return { ...createCustomerIdentityServices({ provider, tenantId, accountSecurityService, accountDeletionService }), accountSecurityService, accountDeletionService, oidcLoginProvider: typeof provider.beginLogin === 'function' ? provider : null, close: typeof provider.close === 'function' ? provider.close.bind(provider) : null };
}

async function loadCustomerDatabaseAuthenticationServices() {
  const modulePath = process.env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE;
  if (!modulePath) return null;
  if (process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE) {
    throw new Error('Configure either IDENTITY_CUSTOMER_PROVIDER_MODULE or IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE, not both.');
  }
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  if (!tenantId) throw new Error('IDENTITY_CUSTOMER_TENANT_ID is required when a customer database authentication module is configured.');
  const loaded = await loadTrustedOperatorModule(modulePath, 'IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE');
  const factory = loaded.createCustomerDatabaseAuthenticationProvider ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('Customer database authentication module must export createCustomerDatabaseAuthenticationProvider().');
  }
  const provider = await factory({ tenantId, env: process.env });
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true' && typeof provider.healthCheck !== 'function') {
    throw new Error('Self-hosted profile requires customer database authentication provider healthCheck().');
  }
  return createCustomerDatabaseAuthenticationServices({ provider, tenantId });
}

async function loadCustomerMetadataRegistries(customerServices) {
  const modulePath = process.env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE;
  if (!modulePath) {
    // Customer identity, credentials and sessions remain owned by the customer provider.
    // Process-local registries are permitted only for local development/tests or
    // the explicitly acknowledged standalone production profile. All other
    // production profiles are release-gated and validate their persistence providers.
    return null;
  }
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  if (!tenantId) throw new Error('IDENTITY_CUSTOMER_TENANT_ID is required for the customer metadata store.');
  const metadataProviderModule = modulePath === 'builtin:postgres'
    ? { path: './postgres-customer-metadata-store.mjs', factory: 'createPostgresCustomerMetadataStore' }
    : modulePath === 'builtin:remote-http'
      ? { path: './remote-customer-metadata-store.mjs', factory: 'createRemoteCustomerMetadataStore' }
      : null;
  const loaded = metadataProviderModule
    ? await import(metadataProviderModule.path)
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_CUSTOMER_METADATA_STORE_MODULE');
  const factory = metadataProviderModule
    ? loaded[metadataProviderModule.factory]
    : loaded.createCustomerMetadataStore ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('Customer metadata store module must export createCustomerMetadataStore().');
  const provider = await factory({ tenantId, env: process.env });
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true' && typeof provider.healthCheck !== 'function') {
    throw new Error('Self-hosted profile requires customer metadata store healthCheck().');
  }
  return createCustomerMetadataRegistries({ provider, tenantId });
}

async function loadFirstPartyEmailDelivery() {
  const modulePath = process.env.IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE;
  if (!modulePath) throw new Error('Metadusk authority requires IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE.');
  const loaded = modulePath === 'builtin:cloudflare-relay'
    ? await import('./cloudflare-email-delivery-provider.mjs')
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE');
  const factory = loaded.createEmailDeliveryProvider ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('Email delivery provider must export createEmailDeliveryProvider().');
  const provider = await factory({ env: process.env });
  for (const method of ['sendPasswordReset','sendEmailVerification','healthCheck']) {
    if (typeof provider?.[method] !== 'function') throw new Error('Email delivery provider is missing ' + method + '().');
  }
  return provider;
}

async function loadAccountSecurityRateLimiter(pool, { ephemeralPreview = false, standaloneProduction = false } = {}) {
  const modulePath = process.env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE;
  if (!modulePath) {
    if (ephemeralPreview || standaloneProduction) return createEphemeralAccountSecurityRateLimiter();
    if (process.env.IDENTITY_AUTHORITY === 'metadusk') throw new Error('Metadusk authority requires a distributed account-security rate limiter.');
    return undefined;
  }
  const loaded = modulePath === 'builtin:redis'
    ? await import('./redis-account-security-rate-limiter.mjs')
    : modulePath === 'builtin:postgres'
      ? await import('./postgres-account-security-rate-limiter.mjs')
      : await loadTrustedOperatorModule(modulePath, 'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE');
  const factory = modulePath === 'builtin:redis'
    ? loaded.createRedisAccountSecurityRateLimiter
    : modulePath === 'builtin:postgres'
      ? loaded.createPostgresAccountSecurityRateLimiter
      : loaded.createAccountSecurityRateLimiter ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('Account-security rate limiter module must export createAccountSecurityRateLimiter().');
  const limiter = await factory({ env: process.env, pool });
  if (typeof limiter !== 'function') throw new Error('Account-security rate limiter factory must return a function.');
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true' && typeof limiter.healthCheck !== 'function') {
    throw new Error('Self-hosted profile requires distributed rate limiter healthCheck().');
  }
  return limiter;
}

async function loadSigningKeyStore({ ephemeralPreview = false } = {}) {
  const modulePath = process.env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE;
  if (!modulePath) {
    if (ephemeralPreview) return new Ed25519SigningKeyStore();
    if (process.env.IDENTITY_AUTHORITY === 'metadusk') throw new Error('Metadusk authority requires a managed Ed25519 signing-key provider.');
    return new Ed25519SigningKeyStore();
  }
  const builtinProvider = modulePath === 'builtin:aws-kms'
    ? { path: './aws-kms-signing-provider.mjs', factoryName: 'createAwsKmsSigningKeyProvider' }
    : modulePath === 'builtin:cloudflare-remote'
      ? { path: './cloudflare-remote-signing-provider.mjs', factoryName: 'createCloudflareRemoteSigningKeyProvider' }
      : null;
  const loaded = builtinProvider
    ? await import(builtinProvider.path)
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_SIGNING_KEY_PROVIDER_MODULE');
  const factory = builtinProvider
    ? loaded[builtinProvider.factoryName]
    : loaded.createSigningKeyProvider ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('Signing-key provider module must export createSigningKeyProvider().');
  const provider = await factory({ env: process.env });
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true' && typeof provider.healthCheck !== 'function') {
    throw new Error('Self-hosted profile requires managed signing-key provider healthCheck().');
  }
  return new ManagedEd25519SigningKeyStore(provider);
}


async function loadDiiMasSubjectTrustProvider() {
  const modulePath = process.env.IDENTITY_MAS_SUBJECT_TRUST_MODULE;
  if (!modulePath) return null;
  const loaded = modulePath === 'builtin:mas-postgres-evidence'
    ? await import('./mas-postgres-evidence-trust-provider.mjs')
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_MAS_SUBJECT_TRUST_MODULE');
  const factory = loaded.createDiiMasSubjectTrustProvider ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('MAS subject trust module must export createDiiMasSubjectTrustProvider().');
  }
  const provider = await factory({ env: process.env });
  for (const method of ['verifyTenantBindingEvidence', 'verifyTenantBindingEvidenceHealthCheck']) {
    if (typeof provider?.[method] !== 'function') {
      throw new Error('MAS subject trust provider is missing ' + method + '().');
    }
  }
  if (!provider.evidenceVerifier ||
      typeof provider.evidenceVerifier.verifyMasSubjectLink !== 'function' ||
      typeof provider.evidenceVerifier.healthCheck !== 'function' ||
      typeof provider.healthCheck !== 'function') {
    throw new Error('MAS subject trust provider must expose subject-link verification and health checks.');
  }
  return provider;
}

async function loadDiiMasAuthenticationService(stateAuthorityRuntime) {
  const modulePath = process.env.IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE;
  if (!modulePath) {
    throw Object.assign(new Error('First-party DII requires an approved MAS authentication runtime module.'), {
      code: 'DII_MAS_SESSION_VALIDATION_REQUIRED',
    });
  }
  // The canonical image may bundle the private MAS workspace package.
  // Keep operator modules as an explicit override; never fall back to local auth.
  const loaded = modulePath === 'builtin:mas-package'
    ? await import('@metadusk/mas-authentication/dii-compatible-runtime-bootstrap')
    : await loadTrustedOperatorModule(
      modulePath, 'IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE',
    );
  const factory = loaded.createDiiMasAuthenticationService ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new Error('MAS authentication runtime module must export createDiiMasAuthenticationService().');
  }
  const service = await factory({ env: process.env, stateAuthorityRuntime });
  if (!service || typeof service.authenticate !== 'function' ||
      typeof service.healthCheck !== 'function') {
    throw Object.assign(new Error('MAS authentication runtime must expose authenticate() and healthCheck().'), {
      code: 'DII_MAS_SESSION_VALIDATION_REQUIRED',
    });
  }
  return service;
}

async function loadDiiMasRegistrationRuntime(persistence) {
  if (process.env.IDENTITY_MAS_REGISTRATION_ENABLED !== 'true') return null;
  const modulePath = process.env.IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE;
  if (!modulePath) throw new Error('MAS registration requires IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE.');
  const loaded = modulePath === 'builtin:dii-state-authority'
    ? await import('./dii-mas-state-authority-runtime-provider.mjs')
    : await loadTrustedOperatorModule(modulePath, 'IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE');
  const factory = loaded.createDiiMasRegistrationRuntimeProvider ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('MAS registration runtime module must export createDiiMasRegistrationRuntimeProvider().');
  const provider = await factory({ env: process.env });
  let server;
  try {
    if (!provider || typeof provider.healthCheck !== 'function') {
      throw new Error('MAS registration runtime provider must expose healthCheck().');
    }
    if (!provider.tlsOptions || !provider.registrationService || !provider.resolvePeerCertificate ||
        !provider.resolveMasPublicKey || typeof provider.registrationService.consumeServiceNonce !== 'function' || !provider.diiSigningKeyProvider ||
        typeof provider.expectedAuthority !== 'string') {
      throw new Error('MAS registration runtime provider is missing required trust, identity or replay authorities.');
    }
    const subjectResolutionService = provider.subjectResolutionService ??
      (persistence?.masSubjectReferenceRegistry
        ? new DiiMasSubjectResolutionService({ subjectRepository: persistence.masSubjectReferenceRegistry })
        : null);
    if (!subjectResolutionService || typeof subjectResolutionService.resolveSubject !== 'function' ||
        typeof subjectResolutionService.healthCheck !== 'function' ||
        await subjectResolutionService.healthCheck() !== true) {
      throw new Error('MAS subject resolution requires a healthy durable DII principal-reference authority.');
    }
    const { createDiiMasRegistrationHttpRuntime, createDiiMasRegistrationHttpServer } =
      await import('./dii-mas-registration-http-runtime.mjs');
    const runtime = createDiiMasRegistrationHttpRuntime({
      registrationService: provider.registrationService,
      subjectResolutionService,
      subjectReferenceStatusService: provider.subjectReferenceStatusService,
      expectedAuthority: provider.expectedAuthority,
      resolvePeerCertificate: provider.resolvePeerCertificate,
      resolveMasPublicKey: provider.resolveMasPublicKey,
      authorizeOperation: provider.authorizeOperation,
      diiSigningKeyProvider: provider.diiSigningKeyProvider,
      freshness: provider.freshness,
    });
    server = createDiiMasRegistrationHttpServer({ adapter: runtime.adapter, tlsOptions: provider.tlsOptions });
    const port = Number(process.env.IDENTITY_MAS_REGISTRATION_PORT);
    const host = process.env.IDENTITY_MAS_REGISTRATION_HOST;
    if (!Number.isInteger(port) || port < 1 || port > 65535 || typeof host !== 'string' || isIP(host) === 0) {
      throw new Error('MAS registration requires an explicit valid host and port.');
    }
    return {
      server, host, port,
      healthCheck: async () => {
        try {
          const [providerReady, subjectReady] = await Promise.all([
            provider.healthCheck(), subjectResolutionService.healthCheck(),
          ]);
          return (providerReady === true || providerReady?.status === 'ready') && subjectReady === true;
        } catch { return false; }
      },
      close: async () => {
        try {
          if (server.listening) await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        } finally {
          if (typeof provider.close === 'function') await provider.close();
        }
      },
    };
  } catch (error) {
    try {
      if (server?.listening) await new Promise(resolve => server.close(() => resolve()));
    } finally {
      if (typeof provider?.close === 'function') await provider.close();
    }
    throw error;
  }
}
async function loadDiiMasAuthorizationRuntime(persistence, stateAuthorityRuntime = null) {
  if (process.env.IDENTITY_MAS_AUTHORIZATION_ENABLED !== 'true') return null;
  if (Boolean(persistence) === Boolean(stateAuthorityRuntime)) {
    throw new Error('MAS authorization requires exactly one durable DII persistence composition.');
  }
  const modulePath = process.env.IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE;
  if (!modulePath) throw new Error('MAS authorization requires IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE.');
  const loaded = await loadTrustedOperatorModule(modulePath, 'IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE');
  const factory = loaded.createDiiMasAuthorizationTrustProvider ?? loaded.default;
  if (typeof factory !== 'function') throw new Error('MAS authorization trust module must export createDiiMasAuthorizationTrustProvider().');
  const trustProvider = await factory({ env: process.env });
  let runtime;
  let server;
  try {
    if (!trustProvider || typeof trustProvider.healthCheck !== 'function' ||
        typeof trustProvider.createDecisionWindow !== 'function') {
      throw new Error('MAS authorization trust provider must expose healthCheck() and createDecisionWindow().');
    }
    const { createDiiMasAuthorizationHttpRuntime, createDiiMasAuthorizationHttpServer,
      assertDiiMasAuthorizationRuntimeHealthy } =
      await import('./dii-mas-authorization-http-runtime.mjs');
    runtime = createDiiMasAuthorizationHttpRuntime({
      ...(persistence ? { persistence } : {}),
      ...(stateAuthorityRuntime ? { stateAuthorityRuntime } : {}),
      trustProvider, createDecisionWindow: trustProvider.createDecisionWindow.bind(trustProvider),
      ...(typeof trustProvider.now === 'function' ? { now: trustProvider.now.bind(trustProvider) } : {}),
    });
    const port = Number(process.env.IDENTITY_MAS_AUTHORIZATION_PORT);
    const host = process.env.IDENTITY_MAS_AUTHORIZATION_HOST;
    if (!Number.isInteger(port) || port < 1 || port > 65535 || typeof host !== 'string' || isIP(host) === 0) {
      throw new Error('MAS authorization requires an explicit valid host and port.');
    }
    await assertDiiMasAuthorizationRuntimeHealthy(runtime);
    server = createDiiMasAuthorizationHttpServer({ adapter: runtime.adapter, tlsOptions: runtime.tlsOptions });
    return {
      server, host, port, healthCheck: runtime.healthCheck,
      close: async () => {
        try {
          if (server.listening) await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        } finally {
          if (typeof runtime.close === 'function') await runtime.close();
        }
      },
    };
  } catch (error) {
    try {
      if (server?.listening) await new Promise(resolve => server.close(() => resolve()));
    } finally {
      if (typeof runtime?.close === 'function') await runtime.close();
      else if (typeof trustProvider?.close === 'function') await trustProvider.close();
    }
    throw error;
  }
}

async function main() {
  if (process.env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK === 'true') {
    const preflight = validateSelfHostedEnvironment(process.env, process.versions.node, process.getuid?.() ?? 0);
    if (!preflight.ok) throw Object.assign(new Error('Self-hosted runtime preflight failed.'), { code: 'SELF_HOSTED_PREFLIGHT_FAILED' });
  }
  const delegatedProduction = process.env.IDENTITY_RUNTIME_PROFILE === 'delegated-production';
  const firstPartyProduction = process.env.IDENTITY_RUNTIME_PROFILE === 'first-party-production';
  const firstPartyStandalone = process.env.IDENTITY_RUNTIME_PROFILE === 'first-party-standalone';
  const standaloneProduction = process.env.IDENTITY_RUNTIME_PROFILE === 'standalone';
  if (process.env.NODE_ENV === 'production') {
    // Production is allow-listed: legacy PostgreSQL first-party and process-memory standalone aliases are retired.
    if (!delegatedProduction && !firstPartyStandalone) {
      throw new Error('Production startup supports only delegated-production or first-party-standalone; legacy PostgreSQL first-party-production and process-memory standalone profiles are disabled.');
    }
    const preflight = validateSelfHostedEnvironment(process.env, process.versions.node, process.getuid?.() ?? 0);
    if (!preflight.ok) throw Object.assign(new Error('Production runtime preflight failed.'), { code: 'PRODUCTION_PREFLIGHT_FAILED' });
  } else if (delegatedProduction || firstPartyProduction || firstPartyStandalone || standaloneProduction) {
    throw new Error('Production runtime profiles require NODE_ENV=production.');
  }

  if (firstPartyStandalone) {
    let masAuthenticationService = null;
    let diiMasRegistrationRuntime = null;
    let diiMasAuthorizationRuntime = null;
    let runtime = null;
    try {
      const stateAuthorityRuntime = createDiiFirstPartyStateAuthorityRuntime();
      masAuthenticationService = await loadDiiMasAuthenticationService(stateAuthorityRuntime);
      diiMasRegistrationRuntime = await loadDiiMasRegistrationRuntime(null);
      diiMasAuthorizationRuntime = await loadDiiMasAuthorizationRuntime(null, stateAuthorityRuntime);
      runtime = createDiiFirstPartyStandaloneRuntime({
        env: process.env,
        stateAuthorityRuntime,
        masAuthenticationService,
        registrationRuntime: diiMasRegistrationRuntime,
        authorizationRuntime: diiMasAuthorizationRuntime,
      });
      if (await runtime.readinessCheck() !== true) {
        throw Object.assign(new Error('First-party DII State Authority or MAS dependency readiness failed.'), {
          code: 'DII_FIRST_PARTY_DEPENDENCY_UNAVAILABLE',
        });
      }
    } catch (error) {
      await closeDiiFirstPartyStartupDependencies({
        runtime,
        registrationRuntime: diiMasRegistrationRuntime,
        authorizationRuntime: diiMasAuthorizationRuntime,
        masAuthenticationService,
      });
      throw error;    }
    runtime.server.listen(runtime.port, runtime.host, () =>
      process.stdout.write('Metadusk DII first-party State Authority runtime listening on ' + runtime.host + ':' + runtime.port + '\n'));
    runtime.registrationRuntime.server.listen(runtime.registrationRuntime.port, runtime.registrationRuntime.host, () =>
      process.stdout.write('Metadusk DII MAS registration listener ready on ' + runtime.registrationRuntime.host + ':' + runtime.registrationRuntime.port + '\n'));
    runtime.authorizationRuntime.server.listen(runtime.authorizationRuntime.port, runtime.authorizationRuntime.host, () =>
      process.stdout.write('Metadusk DII MAS authorization listener ready on ' + runtime.authorizationRuntime.host + ':' + runtime.authorizationRuntime.port + '\n'));
    for (const signal of ['SIGINT', 'SIGTERM']) {
      process.once(signal, () => {
        runtime.shutdown().catch(() => {
          process.stderr.write('Metadusk DII first-party shutdown failed.\n');
          process.exitCode = 1;
        });
      });
    }
    return;
  }

  const authority = process.env.IDENTITY_AUTHORITY ?? 'customer';
  if (!['customer', 'metadusk'].includes(authority)) throw new Error('IDENTITY_AUTHORITY must be customer or metadusk.');
  const selectedPersistenceProvider = process.env.IDENTITY_PERSISTENCE_PROVIDER;
  if (selectedPersistenceProvider === 'metadusk-mis') {
    throw Object.assign(
      new Error('MIS persistence provider is not implemented or qualified; refusing fallback to memory or customer PostgreSQL.'),
      { code: 'MIS_PERSISTENCE_NOT_AVAILABLE' },
    );
  }
  if (selectedPersistenceProvider !== undefined && selectedPersistenceProvider !== '') {
    throw new Error('IDENTITY_PERSISTENCE_PROVIDER is unsupported by this runtime build.');
  }
  const mode = process.env.IDENTITY_PERSISTENCE ?? 'memory';
  if (firstPartyProduction) requireFirstPartyMasAuthority(process.env.IDENTITY_MAS_AUTHORITY_ID);
  if (!['memory', 'postgres'].includes(mode)) throw new Error('IDENTITY_PERSISTENCE must be memory or postgres.');
  const ephemeralPreview = process.env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true';
  if (process.env.NODE_ENV === 'production') {
    const profile = delegatedProduction ? 'delegated-production'
      : firstPartyProduction ? 'first-party-production'
        : standaloneProduction ? 'standalone' : null;
    assertProductionStorageBoundary({
      profile,
      authority,
      persistenceMode: mode,
      databaseOwner: process.env.IDENTITY_DATABASE_OWNER ??
        (authority === 'metadusk' ? 'metadusk' : undefined),
    });
  }
  const durableStaging = process.env.IDENTITY_STAGING_DURABLE === 'true';
  if (ephemeralPreview && durableStaging) {
    throw new Error('Choose exactly one DII staging profile: ephemeral preview or durable staging.');
  }
  if (durableStaging) {
    const { validateDurableStagingEnvironment } = await import('./staging-durability.mjs');
    const validation = validateDurableStagingEnvironment(process.env);
    if (!validation.ok) throw Object.assign(
      new Error('Durable DII staging configuration is incomplete: ' + validation.errors.join(' ')),
      { code: 'DURABLE_STAGING_CONFIGURATION_INVALID' },
    );
  }
  if (ephemeralPreview) {
    const databaseVariables = ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL'];
    if (process.env.NODE_ENV !== 'staging' || authority !== 'metadusk' || mode !== 'memory' ||
        process.env.IDENTITY_AUTO_MIGRATE === 'true' || process.env.IDENTITY_DATABASE_OWNER ||
        databaseVariables.some(name => process.env[name])) {
      throw new Error('Ephemeral Metadusk preview requires staging, memory-only persistence and no database configuration.');
    }
    if (process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE || process.env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE ||
        process.env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE || process.env.IDENTITY_CUSTOMER_TENANT_ID ||
        process.env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE || process.env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE) {
      throw new Error('Ephemeral Metadusk preview cannot load external persistence, signing or rate-limit providers.');
    }
  }

  let customerServices = null;
  let customerMetadata = null;
  let customerAuthMode = authority === 'metadusk' ? 'legacy-first-party' : 'development-local';
  if (authority === 'metadusk') {
    if (process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE || process.env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE ||
        process.env.IDENTITY_CUSTOMER_TENANT_ID) {
      throw new Error('Metadusk authority cannot load customer-owned identity or metadata providers.');
    }
    if (mode !== 'postgres' && !ephemeralPreview) {
      throw new Error('Metadusk authority requires PostgreSQL persistence.');
    }
    const databaseOwner = process.env.IDENTITY_DATABASE_OWNER ?? 'metadusk';
    if (ephemeralPreview) {
      customerAuthMode = 'ephemeral-staging-preview';
    } else {
    if (!['metadusk', 'customer'].includes(databaseOwner)) {
      throw new Error('IDENTITY_DATABASE_OWNER must be metadusk or customer.');
    }
    if (databaseOwner === 'metadusk' && process.env.IDENTITY_AUTO_MIGRATE !== 'true') {
      throw new Error('Metadusk-owned staging persistence requires explicit IDENTITY_AUTO_MIGRATE=true.');
    }
    if (databaseOwner === 'customer' && process.env.IDENTITY_AUTO_MIGRATE === 'true') {
      throw new Error('Customer-owned database migrations must be applied by the customer; runtime auto-migration is forbidden.');
    }
    if (databaseOwner === 'customer' && !process.env.IDENTITY_CUSTOMER_DATABASE_URL) {
      throw new Error('Customer-owned first-party persistence requires IDENTITY_CUSTOMER_DATABASE_URL.');
    }
    if (!ephemeralPreview && (!process.env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE || !process.env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE)) {
      throw new Error('Metadusk authority requires managed signing-key and distributed rate-limiter providers.');
    }
    }
  } else {
    // DII's delegated launch path uses customer-owned identity providers; DII itself remains database-free.
    if (delegatedProduction && (
      !process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE || process.env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE ||
      !process.env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE ||
      !process.env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE ||
      !process.env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE
    )) {
      throw new Error('Delegated production requires customer identity, customer metadata, managed signing and distributed rate-limit providers.');
    }
    const oidcLoginMode = process.env.IDENTITY_CUSTOMER_PROVIDER_MODULE === 'builtin:oidc';
    if (oidcLoginMode) customerMetadata = await loadCustomerMetadataRegistries(null);
    const delegatedCustomerServices = await loadCustomerIdentityServices(customerMetadata);
    const databaseCustomerServices = await loadCustomerDatabaseAuthenticationServices();
    if (delegatedCustomerServices && databaseCustomerServices) {
      throw new Error('Configure exactly one customer authentication mode: delegated customer provider or customer database authentication.');
    }
    customerServices = delegatedCustomerServices ?? databaseCustomerServices;
    if (process.env.NODE_ENV === 'staging' && !customerServices) {
      throw new Error('Staging customer authority requires an explicit customer identity or database authentication provider; process-local identity and session state are development-only.');
    }
    customerAuthMode = oidcLoginMode ? 'oidc-authorization-code' : delegatedCustomerServices ? 'delegated-provider' : databaseCustomerServices ? 'customer-database' : 'development-local';
    if (!oidcLoginMode) customerMetadata = await loadCustomerMetadataRegistries(customerServices);
    if (delegatedProduction && (!(delegatedCustomerServices || databaseCustomerServices) || !customerMetadata)) {
      throw new Error('Delegated production cannot start without customer-owned OIDC identity and metadata/OAuth providers.');
    }
    if (customerServices && mode === 'postgres') {
      throw new Error('Customer authentication mode cannot use the Metadusk PostgreSQL identity repository. Use customer-owned authentication and metadata adapters.');
    }
  }

  let pool = null;
  let persistence = null;
  // MAS evidence trust is a separate provider and may be required by any DII
  // storage profile; it must not be coupled to DII's PostgreSQL choice.
  const masSubjectTrustProvider = await loadDiiMasSubjectTrustProvider();
  if (mode === 'postgres') {
    const customerOwnedFirstParty = authority === 'metadusk' &&
      process.env.IDENTITY_DATABASE_OWNER === 'customer';
    if (customerOwnedFirstParty) {
      pool = await createPostgresPool({ connectionString: process.env.IDENTITY_CUSTOMER_DATABASE_URL });
      await assertLeastPrivilegeRuntimeRole(pool);
      await verifyMigrations(pool);
    } else {
      if (process.env.IDENTITY_AUTO_MIGRATE !== 'true') {
        throw new Error('PostgreSQL development mode requires explicit IDENTITY_AUTO_MIGRATE=true; migrations are never run implicitly.');
      }
      pool = await createPostgresPool();
      await migrate(pool);
    }
    persistence = createPostgresPersistence(pool, {
      masAuthorityId: process.env.IDENTITY_MAS_AUTHORITY_ID,
      verifyTenantBindingEvidence: masSubjectTrustProvider?.verifyTenantBindingEvidence,
      verifyTenantBindingEvidenceHealthCheck: masSubjectTrustProvider?.verifyTenantBindingEvidenceHealthCheck,
      evidenceVerifier: masSubjectTrustProvider?.evidenceVerifier,
    });
  }

  const identityRepository = delegatedProduction ? null : (persistence?.identityRepository ?? new InMemoryIdentityRepository());
  const sessions = delegatedProduction ? null : (persistence?.sessions ?? new InMemorySessionService());
  const identityLifecycle = { revokeIdentityTokens: null };
  const identityService = customerServices?.identityService ?? (persistence
    ? new IdentityService(identityRepository)
    : new IdentityService(identityRepository, {
      onStatusChange: async (identityId, status) => {
        await sessions.revokeAllForIdentity(identityId);
        await identityLifecycle.revokeIdentityTokens?.(identityId);
      },
    }));
  const emailDelivery = authority === 'metadusk' && !ephemeralPreview ? await loadFirstPartyEmailDelivery() : null;
  const firstPartyAccountSecurity = authority === 'metadusk' && !ephemeralPreview
    ? await loadFirstPartyAccountSecurityProvider({
      modulePath: process.env.IDENTITY_FIRST_PARTY_ACCOUNT_SECURITY_PROVIDER_MODULE,
      postgresProviderFactory: dependencies => createFirstPartyAccountSecurityService(dependencies),
      dependencies: {
        pool, identityRepository, sessions,
        encryptionKey: durableStaging || firstPartyProduction
          ? (await import('./staging-durability.mjs')).loadMfaEncryptionKey(process.env)
          : process.env.IDENTITY_MFA_ENCRYPTION_KEY,
        emailDelivery,
      },
      requireProductionGuarantees: process.env.NODE_ENV === 'production',
    })
    : null;
  const accountDeletionService = customerServices?.accountDeletionService ??
    (authority === 'metadusk' ? persistence?.accountDeletion : undefined);
  const authenticationService = customerServices?.authenticationService ??
    new AuthenticationService({ identityRepository, identityService, sessions, accountSecurityService: firstPartyAccountSecurity, accountDeletionService });
  const applicationRegistry = customerMetadata?.applicationRegistry ?? persistence?.applicationRegistry ?? new InMemoryApplicationRegistry();
  const organisationRegistry = customerMetadata?.organisationRegistry ?? persistence?.organisationRegistry ?? new InMemoryOrganisationRegistry();
  const organisationService = new OrganisationService(organisationRegistry, identityService);
  const serviceIdentityRegistry = customerMetadata?.serviceIdentityRegistry ?? persistence?.serviceIdentityRegistry ?? new InMemoryServiceIdentityRegistry();
  const authorizationService = new AuthorizationService({ organisationRegistry, serviceIdentityRegistry });
  const signingKeys = await loadSigningKeyStore({ ephemeralPreview });
  const awsWorkloadOidc = process.env.IDENTITY_AWS_WORKLOAD_ISSUER
    ? createAwsWorkloadOidc({ env: process.env }) : null;
  const accountSecurityRateLimiter = await loadAccountSecurityRateLimiter(pool, { ephemeralPreview, standaloneProduction });  if (delegatedProduction && (
      !customerServices?.identityService ||
      !customerMetadata?.applicationRegistry ||
      !customerMetadata?.organisationRegistry ||
      !customerMetadata?.serviceIdentityRegistry ||
      !customerMetadata?.federationRegistry ||
      !customerMetadata?.oauthStateStore ||
      !customerMetadata?.revocationStore ||
      typeof customerMetadata.healthCheck !== 'function' ||
      typeof customerServices.healthCheck !== 'function' ||
      typeof signingKeys.healthCheck !== 'function' ||
      typeof accountSecurityRateLimiter?.healthCheck !== 'function')) {
    throw new Error('Delegated production requires health-checked customer identity, metadata/OAuth, managed signing and distributed rate-limit providers.');
  }
  if (standaloneProduction && typeof accountSecurityRateLimiter?.healthCheck !== 'function') {
    throw new Error('Standalone production requires the bundled bounded rate limiter.');
  }
  const readinessChecks = [];
  const diiMasRegistrationRuntime = await loadDiiMasRegistrationRuntime(persistence);
  const diiMasAuthorizationRuntime = await loadDiiMasAuthorizationRuntime(persistence);
  const credentialAuthorityBoundary = resolveCredentialAuthorityBoundary({
    profile: process.env.IDENTITY_RUNTIME_PROFILE,
    masRegistrationRuntime: diiMasRegistrationRuntime,
  });
  if (masSubjectTrustProvider) readinessChecks.push(() => masSubjectTrustProvider.healthCheck());
  if (diiMasRegistrationRuntime) readinessChecks.push(() => diiMasRegistrationRuntime.healthCheck());
  if (diiMasAuthorizationRuntime) readinessChecks.push(() => diiMasAuthorizationRuntime.healthCheck());
  if (persistence?.masSubjectReferenceRegistry) {
    readinessChecks.push(() => persistence.masSubjectReferenceRegistry.healthCheck());
  }
  if (persistence?.masTenantOrganisationRegistry) {
    readinessChecks.push(() => persistence.masTenantOrganisationRegistry.healthCheck());
  }
  if (persistence?.masSubjectAuthorizers) {
    readinessChecks.push(() => persistence.masSubjectAuthorizers.healthCheck());
  }
  if (customerServices?.healthCheck) readinessChecks.push(customerServices.healthCheck);
  if (firstPartyAccountSecurity) readinessChecks.push(() => firstPartyAccountSecurity.healthCheck());
  if (customerMetadata?.healthCheck) readinessChecks.push(customerMetadata.healthCheck);
  if (typeof signingKeys.healthCheck === 'function') readinessChecks.push(() => signingKeys.healthCheck());
  if (awsWorkloadOidc) readinessChecks.push(() => awsWorkloadOidc.healthCheck());
  if (typeof accountSecurityRateLimiter?.healthCheck === 'function') readinessChecks.push(() => accountSecurityRateLimiter.healthCheck());
  const readinessCheck = createRuntimeReadinessCheck({ checks: readinessChecks, databasePool: pool });
  const issuer = process.env.IDENTITY_ISSUER ?? 'http://localhost:8788';
  const audiences = (process.env.IDENTITY_TOKEN_AUDIENCES ?? 'metadusk-platform').split(',').map(value => value.trim()).filter(Boolean);
  // DII is the issuer in its own right. The customer OIDC login connector above
  // is an optional inbound federation adapter; it is not the DII token issuer.
  // Standalone remains gated until its no-database state and revocation model is
  // qualified; do not silently promote process-local protocol state to durable.
  const nativeIdentityProvider = standaloneProduction ? null : createNativeIdentityProvider({
    applicationRegistry,
    serviceIdentityRegistry,
    identityService,
    signingKeys,
    issuer,
    audiences,
    revocationStore: customerMetadata?.revocationStore ?? persistence?.revocationStore,
    oidcStateStore: customerMetadata?.oauthStateStore ?? persistence?.oauthStateStore,
    requireDurableState: firstPartyProduction || delegatedProduction,
  });
  const oauthServer = nativeIdentityProvider?.oauthServer ?? null;
  const oidcServer = nativeIdentityProvider?.oidcServer ?? null;
  if (!standaloneProduction && !persistence && !customerServices && !customerMetadata) {
    identityLifecycle.revokeIdentityTokens = (identityId) => oidcServer.revokeIdentity(identityId);
  }
  const federationRegistry = customerMetadata?.federationRegistry ?? persistence?.federationRegistry ?? new InMemoryFederationRegistry();
  const federationService = standaloneProduction ? null : new ProductFederationService({
    registry: federationRegistry, applications: applicationRegistry, identities: identityService,
    oidcServer, signingKeys, issuer, revocationStore: customerMetadata?.revocationStore ?? persistence?.revocationStore,
  });
  const activeAccountSecurityService = customerServices?.accountSecurityService ?? firstPartyAccountSecurity;
  const accountSecurityCapability = (name, fallback) =>
    activeAccountSecurityService?.capabilities &&
    typeof activeAccountSecurityService.capabilities[name] === 'boolean'
      ? activeAccountSecurityService.capabilities[name]
      : fallback;
  const capabilityDocument = createRuntimeCapabilityDocument({
    storageMode: resolveRuntimeStorageMode({
      standalone: standaloneProduction,
      customerIdentityProvider: Boolean(customerServices),
      customerMetadataProvider: Boolean(customerMetadata),
      customerOwnedDatabase: authority === 'metadusk' && process.env.IDENTITY_DATABASE_OWNER === 'customer',
      misProvider: selectedPersistenceProvider === 'metadusk-mis',
    }),
    authority,
    profile: process.env.IDENTITY_RUNTIME_PROFILE ?? (process.env.NODE_ENV === 'production' ? 'production' : 'development'),
    stateAuthorityProvider: Boolean(diiMasRegistrationRuntime),
    services: {
      registration: firstPartyProduction ? Boolean(diiMasRegistrationRuntime) : typeof identityService?.register === 'function',
      proofing: false,
      authentication: firstPartyProduction ? false : typeof authenticationService?.authenticate === 'function',
      lifecycle: typeof identityService?.updateProfile === 'function' && typeof identityService?.setStatus === 'function',
      mfaEnrollment: accountSecurityCapability('beginMfaEnrollment', typeof activeAccountSecurityService?.beginMfaEnrollment === 'function') &&
        accountSecurityCapability('confirmMfaEnrollment', typeof activeAccountSecurityService?.confirmMfaEnrollment === 'function'),
      mfaChallenge: accountSecurityCapability('completeMfaLogin', typeof authenticationService?.completeMfaLogin === 'function'),
      mfaRecovery: activeAccountSecurityService?.capabilities?.recoveryCodes === true ||
        activeAccountSecurityService?.capabilities?.mfaRecovery === true,
      accountRecovery: accountSecurityCapability('requestPasswordReset', typeof activeAccountSecurityService?.requestPasswordReset === 'function') &&
        accountSecurityCapability('completePasswordReset', typeof activeAccountSecurityService?.completePasswordReset === 'function'),
      sessionValidation: typeof authenticationService?.authenticate === 'function',
      sessionRevocation: typeof authenticationService?.logout === 'function' ||
        accountSecurityCapability('revokeSession', typeof activeAccountSecurityService?.revokeSession === 'function') ||
        accountSecurityCapability('revokeAllSessions', typeof activeAccountSecurityService?.revokeAllSessions === 'function'),
      oidc: firstPartyProduction ? false : Boolean(oidcServer),
      auditHistory: false,
      privacyExport: false,
      privacyDeletion: accountDeletionService?.capabilities
        ? accountDeletionService.capabilities.request === true
        : Boolean(accountDeletionService),
      tenantIsolation: Boolean((customerServices && customerMetadata) || persistence),
      rateLimiting: typeof accountSecurityRateLimiter === 'function',
      signing: Boolean(signingKeys),
      keyRotation: signingKeys?.capabilities?.keyRotation === true ||
        (signingKeys instanceof Ed25519SigningKeyStore && typeof signingKeys.rotate === 'function'),
    },
  });
  const server = createIdentityHttpServer({
    federationRegistry, federationService, identityService, authenticationService,
    applicationRegistry, organisationRegistry, organisationService, serviceIdentityRegistry,
    readinessCheck,
    capabilityDocument,
    disableLegacyPasswordFlows: credentialAuthorityBoundary.disableLegacyPasswordFlows,
    disableLegacyTokenFlows: credentialAuthorityBoundary.disableLegacyTokenFlows,
    accountSecurityService: activeAccountSecurityService,
    accountDeletionService,
    accountSecurityRateLimiter,
    oidcLoginProvider: customerServices?.oidcLoginProvider,
    authorizationService, oauthServer, oidcServer, awsWorkloadOidc,
  });
  configureHttpServerPolicy(server);
  const port = Number(process.env.PORT ?? 8788);
  const host = process.env.HOST ?? '127.0.0.1';
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be a valid TCP port.');
  if (typeof host !== 'string' || isIP(host) === 0) throw new Error('HOST must be a valid IPv4 or IPv6 address.');
  if (standaloneProduction) process.stdout.write('DII standalone mode: single-instance and non-durable; process restart clears local identity, session, application and organisation state. OAuth/OIDC token issuance and federation are disabled until durable shared persistence is configured.\n');
  const shutdown = createGracefulShutdown({ server, pool, closeDependencies: [customerServices?.close, customerMetadata?.close, accountSecurityRateLimiter?.close, masSubjectTrustProvider?.close, diiMasRegistrationRuntime?.close, diiMasAuthorizationRuntime?.close, typeof signingKeys.close === 'function' ? signingKeys.close.bind(signingKeys) : null].filter(close => typeof close === 'function') });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => {
      shutdown().catch(() => {
        process.stderr.write('Metadusk Identity shutdown failed.\n');
        process.exitCode = 1;
      });
    });
  }
  server.listen(port, host, () => process.stdout.write(`Metadusk Identity Core listening on ${port} (persistence: ${mode}, customer auth mode: ${customerAuthMode})\n`));
  if (diiMasRegistrationRuntime) {
    diiMasRegistrationRuntime.server.listen(diiMasRegistrationRuntime.port, diiMasRegistrationRuntime.host, () =>
      process.stdout.write('Metadusk DII MAS mTLS registration listener ready on ' + diiMasRegistrationRuntime.host + ':' + diiMasRegistrationRuntime.port + '\n'));
  }
  if (diiMasAuthorizationRuntime) {
    diiMasAuthorizationRuntime.server.listen(diiMasAuthorizationRuntime.port, diiMasAuthorizationRuntime.host, () =>
      process.stdout.write('Metadusk DII MAS mTLS authorization listener ready on ' + diiMasAuthorizationRuntime.host + ':' + diiMasAuthorizationRuntime.port + '\n'));
  }
}

main().catch(error => { process.stderr.write('Metadusk Identity startup failed (' + safeStartupErrorCode(error) + ').\n'); process.exitCode = 1; });