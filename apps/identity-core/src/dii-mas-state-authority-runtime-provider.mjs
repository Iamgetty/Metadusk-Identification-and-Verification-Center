import { loadTrustedOperatorModule } from './trusted-operator-module.mjs';
import { DiiMasRegistrationService } from './dii-mas-registration-service.mjs';
import { DiiMasSubjectResolutionService } from './dii-mas-subject-resolution-service.mjs';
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
  const endpoint = required(env, 'IDENTITY_MAS_STATE_AUTHORITY_URL', 2048);
  const serviceToken = required(env, 'IDENTITY_MAS_STATE_AUTHORITY_TOKEN');
  const identityStateTenantId = required(env, 'IDENTITY_DII_STATE_AUTHORITY_TENANT_ID', 128);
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
      typeof trust.diiSigningKeyProvider !== 'function') {
    throw new Error('MAS registration trust provider is missing TLS or signing authorities.');
  }

  const repository = createDiiMasStateAuthorityRepository({
    endpoint, serviceToken, fetchImpl,
    ...(env.IDENTITY_MAS_STATE_AUTHORITY_TIMEOUT_MS
      ? { timeoutMs: Number(env.IDENTITY_MAS_STATE_AUTHORITY_TIMEOUT_MS) } : {}),
  });
  const identityStateAuthority = createDiiIdentityStateAuthorityClient({
    endpoint, serviceToken, fetchImpl,
    ...(env.IDENTITY_MAS_STATE_AUTHORITY_TIMEOUT_MS
      ? { timeoutMs: Number(env.IDENTITY_MAS_STATE_AUTHORITY_TIMEOUT_MS) } : {}),
  });
  const registrationService = new DiiMasRegistrationService({ registrationRepository: repository });
  const subjectResolutionService = new DiiMasSubjectResolutionService({ subjectRepository: repository });
  return Object.freeze({
    tlsOptions: trust.tlsOptions,
    expectedAuthority: trust.expectedAuthority,
    resolvePeerCertificate: trust.resolvePeerCertificate,
    resolveMasPublicKey: trust.resolveMasPublicKey,
    authorizeOperation: trust.authorizeOperation,
    diiSigningKeyProvider: trust.diiSigningKeyProvider,
    registrationService,
    subjectResolutionService,
    identityStateAuthority,
    healthCheck: async () => {
      try {
        if (typeof trust.healthCheck !== 'function' || await trust.healthCheck() !== true) return false;
        const [registrationAuthority, identityState] = await Promise.all([
          repository.healthCheck(),
          identityStateAuthority.healthCheck(identityStateTenantId),
        ]);
        return registrationAuthority?.status === 'ready' &&
          identityState?.status === 'ready' &&
          identityState?.contractVersion === identityStateAuthority.contractVersion &&
          Array.isArray(identityState?.blockers) &&
          identityState.blockers.length === 0;
      } catch {
        return false;
      }
    },
    ...(typeof trust.close === 'function' ? { close: trust.close.bind(trust) } : {}),
  });
}

export default createDiiMasRegistrationRuntimeProvider;
