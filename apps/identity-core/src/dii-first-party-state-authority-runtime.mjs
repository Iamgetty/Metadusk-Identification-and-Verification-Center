import { loadDiiStateAuthorityToken, assertDedicatedDiiStateAuthorityEndpoint } from './dii-state-authority-credentials.mjs';
import { createDiiIdentityStateAuthorityClient } from './dii-identity-state-authority-client.mjs';
import { DiiStateAuthorityIdentityRepository } from './dii-state-authority-identity-repository.mjs';
import { DiiStateAuthorityOrganisationRegistry } from './dii-state-authority-organisation-registry.mjs';
import { DiiStateAuthorityApplicationRegistry } from './dii-state-authority-application-registry.mjs';
import { DiiStateAuthorityServiceIdentityRegistry } from './dii-state-authority-service-identity-registry.mjs';
import { DiiStateAuthorityAuthorizationPolicyRegistry } from './dii-state-authority-authorization-policy-registry.mjs';
import { DiiStateAuthoritySubjectReferenceRegistry } from './dii-state-authority-subject-reference-registry.mjs';
import { DiiStateAuthorityClientResourceContextRegistry } from './dii-state-authority-client-resource-context-registry.mjs';
import { DiiStateAuthorityAuthorizationRequestReplayRegistry } from './dii-state-authority-authorization-request-replay-registry.mjs';

function required(env, name, max = 4096) {
  const value = env[name];
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new Error(name + ' is required for the DII first-party State Authority runtime.');
  }
  return value;
}

/**
 * Composes durable first-party DII identity, organisation, application, service-identity and policy providers
 * over one dedicated State Authority client and tenant boundary.
 *
 * This factory deliberately does not compose password registration,
 * email-based authentication, sessions, OAuth/OIDC, application credentials,
 * service credentials, sessions, tokens or OAuth/OIDC issuance. MAS remains
 * the credential authority; DII stores service-principal metadata and policy.
 */
export function createDiiFirstPartyStateAuthorityRuntime({
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const endpoint = assertDedicatedDiiStateAuthorityEndpoint(required(env, 'IDENTITY_DII_STATE_AUTHORITY_URL', 2048), env);
  const serviceToken = loadDiiStateAuthorityToken(env);
  const tenantId = required(env, 'IDENTITY_DII_STATE_AUTHORITY_TENANT_ID', 128);
  const authorityId = required(env, 'IDENTITY_MAS_AUTHORITY_ID', 128);
  const timeoutMs = env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS === undefined
    ? 5000
    : Number(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS);
  const authority = createDiiIdentityStateAuthorityClient({
    endpoint, serviceToken, fetchImpl, timeoutMs,
  });
  const createTenantScope = scopedTenantId => {
    if (typeof scopedTenantId !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(scopedTenantId)) {
      throw new TypeError('A canonical DII State Authority tenant ID is required.');
    }
    const identityRepository = new DiiStateAuthorityIdentityRepository({ authority, tenantId: scopedTenantId });
    const organisationRegistry = new DiiStateAuthorityOrganisationRegistry({ authority, tenantId: scopedTenantId });
    const applicationRegistry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId: scopedTenantId });
    const serviceIdentityRegistry = new DiiStateAuthorityServiceIdentityRegistry({ authority, tenantId: scopedTenantId });
    const authorizationPolicyRegistry = new DiiStateAuthorityAuthorizationPolicyRegistry({ authority, tenantId: scopedTenantId });
    const subjectReferenceRegistry = new DiiStateAuthoritySubjectReferenceRegistry({ authority, tenantId: scopedTenantId });
    const clientResourceContextRegistry = new DiiStateAuthorityClientResourceContextRegistry({
      authority, tenantId: scopedTenantId, authorityId,
    });
    const requestReplayRegistry = new DiiStateAuthorityAuthorizationRequestReplayRegistry({
      authority, tenantId: scopedTenantId,
    });
    return Object.freeze({
      tenantId: scopedTenantId,
      identityRepository,
      organisationRegistry,
      applicationRegistry,
      serviceIdentityRegistry,
      authorizationPolicyRegistry,
      subjectReferenceRegistry,
      clientResourceContextRegistry,
      requestReplayRegistry,
      async healthCheck() {
        const [identity, organisation, application, serviceIdentity, authorizationPolicy, subjectReference, clientResourceContext, requestReplay] = await Promise.all([
          identityRepository.healthCheck(),
          organisationRegistry.healthCheck(),
          applicationRegistry.healthCheck(),
          serviceIdentityRegistry.healthCheck(),
          authorizationPolicyRegistry.healthCheck(),
          subjectReferenceRegistry.healthCheck(),
          clientResourceContextRegistry.healthCheck(),
          requestReplayRegistry.healthCheck(),
        ]);
        return identity === true && organisation === true && application === true &&
          serviceIdentity === true && authorizationPolicy === true && subjectReference === true &&
          clientResourceContext === true && requestReplay === true;
      },
    });
  };
  const defaultTenant = createTenantScope(tenantId);
  return Object.freeze({
    authority,
    ...defaultTenant,
    authorityId,
    // Registry instances are tenant-bound. Resolve the signed MAS request's
    // tenant first, then create a fresh scoped adapter over the same durable
    // State Authority client; never reuse another tenant's registry instance.
    forTenant: createTenantScope,
    healthCheck: defaultTenant.healthCheck,
  });
}

export default createDiiFirstPartyStateAuthorityRuntime;
