/**
 * DII first-party identity-state authority contract.
 *
 * This contract is deliberately separate from the portable-identity credential
 * authority contract. DII owns identity decisions; MAS owns authentication
 * credentials, authenticators, MFA/recovery, sessions and tokens. This provider
 * stores DII identity/lifecycle state only and must never become a MAS vault.
 *
 * Contract declarations are interface requirements, not production evidence.
 */
export const DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION = '0.4.0';

export const DII_IDENTITY_STATE_AUTHORITY_OPERATIONS = Object.freeze([
  'healthCheck',
  'createOrRecoverIdentity',
  'getIdentity',
  'createOrganisation',
  'getOrganisation',
  'listOrganisationsForIdentity',
  'getOrganisationMembers',
  'addOrganisationMember',
  'updateOrganisationMemberRole',
  'removeOrganisationMember',
  'bindProofingDecision',
  'transitionIdentityStatus',
  'claimLifecycleOutbox',
  'completeLifecycleOutbox',
  'appendAuditReceipt',
  'readAuditHistory',
  'verifyAuditHistory',
  'exportIdentity',
  'deleteIdentity',
  'createApplicationMetadata',
  'getApplicationMetadata',
  'listApplicationMetadataForOrganisation',
  'updateApplicationMetadata',
  'revokeApplicationMetadata',
  'createServiceIdentityMetadata',
  'getServiceIdentityMetadata',
  'listServiceIdentityMetadataForOrganisation',
  'updateServiceIdentityMetadata',
  'revokeServiceIdentityMetadata',
  'getAuthorizationPolicy',
  'updateAuthorizationPolicy',
  'resolveSubjectReference',
  'bindClientResource',
  'resolveClientResourceContext',
  'revokeClientResource',
  'consumeAuthorizationReplay',
  'pruneAuthorizationReplay',
]);

export const DII_IDENTITY_STATE_AUTHORITY_GUARANTEES = Object.freeze([
  'durableState',
  'strictTenantIsolation',
  'atomicCreateOrRecover',
  'idempotentRetries',
  'crossInstanceConsistency',
  'restartRecovery',
  'atomicProofingDecisionBinding',
  'monotonicIdentityVersion',
  'boundedStatusFreshness',
  'atomicLifecycleOutbox',
  'appendOnlyAuditReceipts',
  'verifiableAuditHistory',
  'privacyExport',
  'privacyDeletion',
  'rollbackDetection',
  'noMasCredentialMaterial',
  'noMasSessionOrTokenMaterial',
  'noDiiApplicationDatabase',
  'durableClientResourceBindings',
  'atomicAuthorizationReplayConsumption',
  'explicitReplayRetention',
]);

const FORBIDDEN_KEYS = new Set([
  'password', 'passwordhash', 'passwordverifier',
  'credential', 'credentials', 'credentialsecret', 'credentialprivatekey',
  'mfaseed', 'mfasecret', 'totpsecret', 'recoverysecret', 'recoverycode',
  'refreshtoken', 'refreshtokenhash', 'accesstoken', 'accesstokenhash',
  'sessiontoken', 'authenticationsession', 'sessionid',
  'privatekey', 'privatejwk', 'signingkey', 'jwksprivatekey',
  'authenticatorsecret', 'webauthnprivatekey',
]);

function fail(message, code = 'DII_IDENTITY_STATE_AUTHORITY_INVALID') {
  return Object.assign(new TypeError(message), { code });
}

/**
 * Validate provider shape and the exact v0.3 contract version.
 * Production guarantee declarations remain claims until live conformance.
 */
export function assertDiiIdentityStateAuthority(provider, {
  requireProductionGuarantees = false,
} = {}) {
  if (!provider || typeof provider !== 'object' || Array.isArray(provider)) {
    throw fail('A DII identity-state authority provider object is required.');
  }
  if (provider.contractVersion !== DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION) {
    throw fail('DII identity-state authority contract version is missing or unsupported.',
      'DII_IDENTITY_STATE_AUTHORITY_VERSION_UNSUPPORTED');
  }
  const missing = DII_IDENTITY_STATE_AUTHORITY_OPERATIONS.filter(
    operation => typeof provider[operation] !== 'function',
  );
  if (missing.length) {
    throw fail('DII identity-state authority is missing operations: ' + missing.join(', '));
  }
  if (requireProductionGuarantees) {
    const unproven = DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.filter(
      guarantee => provider.guarantees?.[guarantee] !== true,
    );
    if (unproven.length) {
      throw fail('DII identity-state authority has undeclared production guarantees: ' + unproven.join(', '),
        'DII_IDENTITY_STATE_AUTHORITY_GUARANTEES_MISSING');
    }
  }
  return provider;
}

/**
 * Recursively reject authentication material at the DII identity-state
 * boundary. Keys are canonicalised to catch camelCase, snake_case and
 * kebab-case spellings. This guard is not a substitute for operation schemas.
 */
export function assertNoMasAuthenticationMaterial(value, path = 'command', ancestors = new WeakSet()) {
  if (!value || typeof value !== 'object') return value;
  if (ancestors.has(value)) {
    throw fail('Cyclic data is forbidden at the DII identity-state boundary: ' + path,
      'DII_IDENTITY_STATE_AUTHORITY_INVALID');
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      value.forEach((item, index) =>
        assertNoMasAuthenticationMaterial(item, path + '[' + index + ']', ancestors));
      return value;
    }
    for (const [key, nested] of Object.entries(value)) {
      const canonicalKey = key.replace(/[_-]/g, '').toLowerCase();
      if (FORBIDDEN_KEYS.has(canonicalKey)) {
        throw fail('Authentication material is forbidden at the DII identity-state boundary: ' + path + '.' + key,
          'DII_MAS_AUTHENTICATION_MATERIAL_FORBIDDEN');
      }
      assertNoMasAuthenticationMaterial(nested, path + '.' + key, ancestors);
    }
    return value;
  } finally {
    ancestors.delete(value);
  }
}
