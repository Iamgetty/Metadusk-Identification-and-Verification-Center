import { OrganisationService } from './organisation-service.mjs';
import { AuthorizationService } from './authorization-service.mjs';

/**
 * Builds the first-party DII HTTP service graph without local credentials,
 * sessions, OAuth/OIDC issuers or in-memory persistence. MAS supplies only the
 * session-validation service; DII State Authority supplies durable identity
 * and metadata/policy providers.
 *
 * The caller must mount the returned services with the three fail-closed HTTP
 * flags. This factory does not start listeners or perform production changes.
 */
export function createDiiFirstPartyHttpServiceComposition({
  stateAuthorityRuntime,
  masAuthenticationService,
} = {}) {
  if (!stateAuthorityRuntime ||
      typeof stateAuthorityRuntime.healthCheck !== 'function' ||
      !stateAuthorityRuntime.identityRepository ||
      !stateAuthorityRuntime.organisationRegistry ||
      !stateAuthorityRuntime.applicationRegistry ||
      !stateAuthorityRuntime.serviceIdentityRegistry ||
      !stateAuthorityRuntime.authorizationPolicyRegistry) {
    throw new TypeError('A complete durable DII State Authority runtime is required.');
  }
  if (!masAuthenticationService ||
      typeof masAuthenticationService.authenticate !== 'function' ||
      typeof masAuthenticationService.healthCheck !== 'function') {
    throw Object.assign(
      new TypeError('A health-checked MAS session-validation service is required; DII cannot validate local sessions.'),
      { code: 'DII_MAS_SESSION_VALIDATION_REQUIRED' },
    );
  }

  const identityService = Object.freeze({
    getById: identityId => stateAuthorityRuntime.identityRepository.findById(identityId),
    updateProfile: (identityId, patch) => stateAuthorityRuntime.identityRepository.updateProfile(identityId, patch),
    setStatus: (identityId, status) => stateAuthorityRuntime.identityRepository.setStatus(identityId, status),
  });
  const organisationService = new OrganisationService(
    stateAuthorityRuntime.organisationRegistry,
    identityService,
  );
  const authorizationService = new AuthorizationService({
    organisationRegistry: stateAuthorityRuntime.organisationRegistry,
    serviceIdentityRegistry: stateAuthorityRuntime.serviceIdentityRegistry,
    authorizationPolicyRegistry: stateAuthorityRuntime.authorizationPolicyRegistry,
  });

  return Object.freeze({
    identityService,
    authenticationService: masAuthenticationService,
    applicationRegistry: stateAuthorityRuntime.applicationRegistry,
    organisationRegistry: stateAuthorityRuntime.organisationRegistry,
    organisationService,
    serviceIdentityRegistry: stateAuthorityRuntime.serviceIdentityRegistry,
    authorizationPolicyRegistry: stateAuthorityRuntime.authorizationPolicyRegistry,
    authorizationService,
    disableLegacyPasswordFlows: true,
    disableLegacyTokenFlows: true,
    diiFirstPartyMetadataOnly: true,
    async healthCheck() {
      const [stateAuthorityReady, masReady] = await Promise.all([
        stateAuthorityRuntime.healthCheck(),
        masAuthenticationService.healthCheck(),
      ]);
      return stateAuthorityReady === true && masReady === true;
    },
  });
}

export default createDiiFirstPartyHttpServiceComposition;
