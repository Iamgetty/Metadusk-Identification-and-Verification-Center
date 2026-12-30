import { createIdentityHttpServer } from './http-server.mjs';
import { configureHttpServerPolicy } from './http-runtime-policy.mjs';
import { createRuntimeReadinessCheck } from './runtime-readiness.mjs';
import { createGracefulShutdown } from './runtime-lifecycle.mjs';
import { createRuntimeCapabilityDocument } from './runtime-capabilities.mjs';
import { assertProductionStorageBoundary } from './production-storage-boundary.mjs';
import { createDiiFirstPartyHttpServiceComposition } from './dii-first-party-http-service-composition.mjs';

/**
 * Builds the database-free first-party DII HTTP runtime. State Authority and
 * MAS authentication are injected explicitly; no local identity/session,
 * credential, signing or OAuth provider is constructed here.
 */
export function createDiiFirstPartyStandaloneRuntime({
  env = process.env,
  stateAuthorityRuntime,
  masAuthenticationService,
  registrationRuntime,
  authorizationRuntime,
} = {}) {
  if (env.NODE_ENV !== 'production' || env.IDENTITY_RUNTIME_PROFILE !== 'first-party-standalone') {
    throw new TypeError('The first-party standalone runtime requires its explicit production profile.');
  }
  if (env.IDENTITY_AUTHORITY !== 'metadusk' || env.IDENTITY_PERSISTENCE !== 'state-authority' ||
      env.IDENTITY_DATABASE_OWNER !== undefined ||
      ['DATABASE_URL', 'IDENTITY_DATABASE_URL', 'IDENTITY_CUSTOMER_DATABASE_URL']
        .some(name => typeof env[name] === 'string' && env[name].trim())) {
    throw Object.assign(new Error('First-party standalone requires State Authority only; database and customer persistence are forbidden.'), {
      code: 'DII_STATE_AUTHORITY_REQUIRED',
    });
  }
  assertProductionStorageBoundary({
    profile: 'first-party-standalone',
    authority: 'metadusk',
    persistenceMode: 'state-authority',
  });
  for (const [name, runtime] of [
    ['MAS registration', registrationRuntime],
    ['MAS authorization', authorizationRuntime],
  ]) {
    if (!runtime || !runtime.server || typeof runtime.healthCheck !== 'function' ||
        typeof runtime.close !== 'function' || !Number.isInteger(runtime.port) ||
        typeof runtime.host !== 'string') {
      throw new TypeError('A qualified ' + name + ' listener is required for first-party DII.');
    }
  }

  const composition = createDiiFirstPartyHttpServiceComposition({
    stateAuthorityRuntime,
    masAuthenticationService,
  });
  const readinessCheck = createRuntimeReadinessCheck({
    checks: [
      () => stateAuthorityRuntime.healthCheck(),
      () => composition.healthCheck(),
      () => registrationRuntime.healthCheck(),
      () => authorizationRuntime.healthCheck(),
    ],
  });
  const capabilityDocument = createRuntimeCapabilityDocument({
    storageMode: 'standalone',
    firstPartyStateAuthority: true,
    authority: 'metadusk',
    profile: 'first-party-standalone',
    stateAuthorityProvider: true,
    services: {
      registration: true,
      authentication: true,
      lifecycle: true,
      sessionValidation: true,
      sessionRevocation: false,
      oidc: false,
      tenantIsolation: true,
      rateLimiting: false,
      signing: false,
      keyRotation: false,
    },
  });
  const server = createIdentityHttpServer({
    ...composition,
    readinessCheck,
    capabilityDocument,
  });
  configureHttpServerPolicy(server);

  const port = Number(env.PORT ?? 8788);
  // DII runs behind its private Cloudflare VPC service inside the container.
  // Bind the container interface by default; operators may still explicitly
  // select loopback for a local-only deployment.
  const host = env.HOST ?? '0.0.0.0';
  if (!Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof host !== 'string' || !['0.0.0.0', '::', '127.0.0.1', '::1'].includes(host)) {
    throw new TypeError('First-party DII requires a valid explicit HTTP host and port.');
  }

  const shutdown = createGracefulShutdown({
    server,
    closeDependencies: [
      registrationRuntime.close.bind(registrationRuntime),
      authorizationRuntime.close.bind(authorizationRuntime),
      ...(typeof masAuthenticationService.close === 'function'
        ? [masAuthenticationService.close.bind(masAuthenticationService)] : []),
    ],
  });
  return Object.freeze({
    server,
    host,
    port,
    readinessCheck,
    capabilityDocument,
    shutdown,
    registrationRuntime,
    authorizationRuntime,
  });
}

export default createDiiFirstPartyStandaloneRuntime;


/**
 * Release dependencies acquired during first-party startup when a later
 * provider, readiness check, or runtime composition fails. Once the aggregate
 * runtime exists, its graceful shutdown owns the same dependencies.
 */
export async function closeDiiFirstPartyStartupDependencies({
  runtime,
  registrationRuntime,
  authorizationRuntime,
  masAuthenticationService,
} = {}) {
  if (runtime && typeof runtime.shutdown === 'function') {
    return Promise.allSettled([runtime.shutdown()]);
  }
  const dependencies = [
    [registrationRuntime, registrationRuntime?.close],
    [authorizationRuntime, authorizationRuntime?.close],
    [masAuthenticationService, masAuthenticationService?.close],
  ];
  return Promise.allSettled(
    dependencies
      .filter(([, close]) => typeof close === 'function')
      .map(([owner, close]) => Promise.resolve().then(() => close.call(owner))),
  );
}
