/**
 * Public, non-sensitive runtime capability discovery for DII.
 *
 * "configured" describes runtime wiring only. It is not proof of security,
 * durability, parity or production qualification; those require conformance
 * evidence for the selected customer storage mode.
 */
export const DII_CAPABILITY_DOCUMENT_VERSION = '1.3.0';
export const DII_STORAGE_MODES = Object.freeze([
  'standalone', 'customer-owned', 'metadusk-mis', 'unselected',
]);
const CAPABILITY_KEYS = Object.freeze([
  'identity.registration', 'identity.proofing', 'identity.authentication',
  'identity.lifecycle', 'mfa.enrollment', 'mfa.challenge', 'mfa.recovery', 'account.recovery',
  'sessions.validation', 'sessions.revocation', 'oauth.oidc', 'audit.history',
  'privacy.export', 'privacy.deletion', 'tenant.isolation',
  'abuse.rate-limiting', 'signing', 'signing.key-rotation',
]);
const status = value => value === true ? 'configured' : 'not-configured';

/**
 * Resolve one of the three customer storage choices from initialized providers.
 * Optional DII State Authority is an independent technical arrangement and is
 * deliberately not represented as a customer storage mode here.
 */
export function resolveRuntimeStorageMode({
  standalone = false,
  customerIdentityProvider = false,
  customerMetadataProvider = false,
  customerOwnedDatabase = false,
  misProvider = false,
} = {}) {
  const customerProviderSelected = customerIdentityProvider || customerMetadataProvider || customerOwnedDatabase;
  if (standalone && (misProvider || customerProviderSelected)) {
    throw new TypeError('Standalone storage cannot be combined with a customer database/provider or MIS.');
  }
  if (misProvider && customerProviderSelected) {
    throw new TypeError('MIS storage cannot be combined with customer-owned storage providers.');
  }
  if (misProvider) return 'metadusk-mis';
  if (standalone) return 'standalone';
  if (customerOwnedDatabase || (customerIdentityProvider && customerMetadataProvider)) return 'customer-owned';
  return 'unselected';
}

export function createRuntimeCapabilityDocument({
  storageMode = 'unselected', authority = 'customer', profile = 'development',
  stateAuthorityProvider = false, firstPartyStateAuthority = false, services = {},
} = {}) {
  if (!DII_STORAGE_MODES.includes(storageMode)) {
    throw new TypeError('IDENTITY_STORAGE_MODE must be standalone, customer-owned, metadusk-mis or unset.');
  }
  if (!['customer', 'metadusk'].includes(authority)) {
    throw new TypeError('Identity authority must be customer or metadusk.');
  }
  const available = {
    'identity.registration': services.registration === true,
    'identity.proofing': services.proofing === true,
    'identity.authentication': services.authentication === true,
    'identity.lifecycle': services.lifecycle === true,
    'mfa.enrollment': services.mfaEnrollment === true,
    'mfa.challenge': services.mfaChallenge === true,
    'mfa.recovery': services.mfaRecovery === true,
    'account.recovery': services.accountRecovery === true,
    'sessions.validation': services.sessionValidation === true,
    'sessions.revocation': services.sessionRevocation === true,
    'oauth.oidc': services.oidc === true,
    'audit.history': services.auditHistory === true,
    'privacy.export': services.privacyExport === true,
    'privacy.deletion': services.privacyDeletion === true,
    'tenant.isolation': services.tenantIsolation === true,
    'abuse.rate-limiting': services.rateLimiting === true,
    'signing': services.signing === true,
    'signing.key-rotation': services.keyRotation === true,
  };
  const capabilities = Object.fromEntries(
    CAPABILITY_KEYS.map(key => [key, Object.freeze({ availability: status(available[key]), assurance: 'unverified' })]),
  );
  return Object.freeze({
    schemaVersion: DII_CAPABILITY_DOCUMENT_VERSION,
    storage: Object.freeze({
      mode: storageMode,
      stateCustody: firstPartyStateAuthority ? 'dii-state-authority'
        : storageMode === 'standalone' ? 'process-memory-non-durable'
        : storageMode === 'customer-owned' ? 'customer-controlled'
          : storageMode === 'metadusk-mis' ? 'metadusk-mis'
            : 'unresolved',
      diiOwnsDatabase: false,
      qualification: storageMode === 'metadusk-mis' ? 'not-production-ready' : 'not-qualified',
    }),
    identityAuthority: authority === 'metadusk' ? 'first-party' : 'delegated',
    stateAuthority: Object.freeze({
      availability: status(stateAuthorityProvider),
      assurance: 'unverified',
      scope: firstPartyStateAuthority ? 'dii-identity-organisation-application-service-policy-and-mas-subject-resolution'
        : stateAuthorityProvider === true ? 'dii-identity-state-and-mas-registration' : 'none',
    }),
    runtimeProfile: profile,
    capabilities: Object.freeze(capabilities),
    qualification: Object.freeze({
      status: 'not-qualified',
      note: 'Runtime wiring is not conformance evidence. Production qualification requires the shared synthetic conformance suite for the selected storage mode and authority profile.',
    }),
  });
}
