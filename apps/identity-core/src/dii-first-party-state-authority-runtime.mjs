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
  const identityRepository = new DiiStateAuthorityIdentityRepository({ authority, tenantId });
  const organisationRegistry = new DiiStateAuthorityOrganisationRegistry({ authority, tenantId });
  const applicationRegistry = new DiiStateAuthorityApplicationRegistry({ authority, tenantId });
  const serviceIdentityRegistry = new DiiStateAuthorityServiceIdentityRegistry({ authority, tenantId });
  const authorizationPolicyRegistry = new DiiStateAuthorityAuthorizationPolicyRegistry({ authority, tenantId });
  const subjectReferenceRegistry = new DiiStateAuthoritySubjectReferenceRegistry({ authority, tenantId });
  const clientResourceContextRegistry = new DiiStateAuthorityClientResourceContextRegistry({ authority, tenantId, authorityId });
  const requestReplayRegistry = new DiiStateAuthorityAuthorizationRequestReplayRegistry({ authority, tenantId });
  return Object.freeze({
    authority,
    tenantId,
    identityRepository,
    organisationRegistry,
    applicationRegistry,
    serviceIdentityRegistry,
    authorizationPolicyRegistry,
    subjectReferenceRegistry,
    clientResourceContextRegistry,
    requestReplayRegistry,
    authorityId,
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
}

export default createDiiFirstPartyStateAuthorityRuntime;
