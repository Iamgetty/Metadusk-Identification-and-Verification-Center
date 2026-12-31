import { loadDiiStateAuthorityToken, assertDedicatedDiiStateAuthorityEndpoint } from './dii-state-authority-credentials.mjs';
import { loadTrustedOperatorModule } from './trusted-operator-module.mjs';
import { DiiMasRegistrationService } from './dii-mas-registration-service.mjs';
import { DiiMasSubjectResolutionService } from './dii-mas-subject-resolution-service.mjs';
import { DiiMasSubjectReferenceStatusService } from './dii-mas-subject-reference-status-service.mjs';
import { createDiiMasStateAuthorityRepository } from './dii-mas-state-authority-repository.mjs';
import { createDiiIdentityStateAuthorityClient } from './dii-identity-state-authority-client.mjs';

function required(env, name, max = 4096) {
  const value = env[name];
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new Error(name + ' is required for the MAS registration runtime.');
  }
  return value;
}

/**
 * Built-in runtime composition for the existing DII State Authority Worker.
 * Certificate/key trust and TLS material remain supplied by a separately
 * approved operator module; this factory never manufactures trust material.
 */
export async function createDiiMasRegistrationRuntimeProvider({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const endpoint = assertDedicatedDiiStateAuthorityEndpoint(required(env, 'IDENTITY_DII_STATE_AUTHORITY_URL', 2048), env);
  const serviceToken = loadDiiStateAuthorityToken(env);
  const trustModulePath = required(env, 'IDENTITY_MAS_REGISTRATION_TRUST_MODULE', 4096);
  const loaded = await loadTrustedOperatorModule(
    trustModulePath, 'IDENTITY_MAS_REGISTRATION_TRUST_MODULE',
  );
  const trustFactory = loaded.createDiiMasRegistrationTrustProvider ?? loaded.default;
  if (typeof trustFactory !== 'function') {
    throw new Error('MAS registration trust module must export createDiiMasRegistrationTrustProvider().');
  }
  const trust = await trustFactory({ env });
  for (const method of ['resolvePeerCertificate', 'resolveMasPublicKey', 'authorizeOperation']) {
    if (typeof trust?.[method] !== 'function') {
      throw new Error('MAS registration trust provider is missing ' + method + '().');
    }
  }
  if (!trust.tlsOptions?.key || !trust.tlsOptions?.cert || !trust.tlsOptions?.ca ||
      typeof trust.expectedAuthority !== 'string' ||
      typeof trust.diiSigningKeyProvider !== 'function' ||
      !trust.freshness || !Number.isSafeInteger(trust.freshness.maxAgeSeconds) || trust.freshness.maxAgeSeconds <= 0 ||
      !Number.isSafeInteger(trust.freshness.maxFutureSkewSeconds) || trust.freshness.maxFutureSkewSeconds < 0) {
    throw new Error('MAS registration trust provider is missing TLS or signing authorities.');
  }

  const repository = createDiiMasStateAuthorityRepository({
    endpoint, serviceToken, fetchImpl,
    ...(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS
      ? { timeoutMs: Number(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS) } : {}),
  });
  const identityStateAuthority = createDiiIdentityStateAuthorityClient({
    endpoint, serviceToken, fetchImpl,
    ...(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS
      ? { timeoutMs: Number(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS) } : {}),
  });
  const registrationService = new DiiMasRegistrationService({ registrationRepository: repository });
  const subjectResolutionService = new DiiMasSubjectResolutionService({ subjectRepository: repository });
  const stateAuthorityHealthTenantId = required(env, 'IDENTITY_DII_STATE_AUTHORITY_TENANT_ID', 256);
  const subjectReferenceRegistry = Object.freeze({
    resolve: input => identityStateAuthority.resolveSubjectReference(input),
    async healthCheck() {
      const result = await identityStateAuthority.healthCheck(stateAuthorityHealthTenantId);
      return result?.status === 'ready' && result.guarantees?.durableState === true &&
        result.guarantees?.strictTenantIsolation === true;
    },
  });
  const subjectReferenceStatusService = new DiiMasSubjectReferenceStatusService({
    subjectReferenceRegistry,
  });
  return Object.freeze({
    tlsOptions: trust.tlsOptions,
    expectedAuthority: trust.expectedAuthority,
    resolvePeerCertificate: trust.resolvePeerCertificate,
    resolveMasPublicKey: trust.resolveMasPublicKey,
    authorizeOperation: trust.authorizeOperation,
    diiSigningKeyProvider: trust.diiSigningKeyProvider,
    freshness: Object.freeze({
      maxAgeSeconds: trust.freshness.maxAgeSeconds,
      maxFutureSkewSeconds: trust.freshness.maxFutureSkewSeconds,
    }),
    registrationService,
    subjectResolutionService,
    subjectReferenceStatusService,
    subjectReferenceRegistry,
    // Internal DII-owned identity/lifecycle state adapter. This does not expose
    // user authentication routes or replace the atomic MAS registration path.
    identityStateAuthority,
    healthCheck: async () => {
      try {
        if (typeof trust.healthCheck !== 'function' || await trust.healthCheck() !== true) return false;
        const authority = await repository.healthCheck();
        return authority?.status === 'ready' && await subjectReferenceStatusService.healthCheck() === true;
      } catch {
        return false;
      }
    },
    ...(typeof trust.close === 'function' ? { close: trust.close.bind(trust) } : {}),
  });
}

export default createDiiMasRegistrationRuntimeProvider;
