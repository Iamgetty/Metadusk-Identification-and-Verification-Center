/**
 * External state-authority contract for first-party portable identity
 * credentials in DII's database-independent deployment.
 *
 * The provider is an authenticated authority/API, not a DII-owned database.
 * It owns durable status, one-time challenge consumption, recovery state,
 * revocation and verifiable audit history. DII owns credential signing and verification.
 */
export const PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION = '1.1.0';

export const PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS = Object.freeze([
  'healthCheck',
  'registerCredential',
  'getCredentialStatus',
  'createHolderChallenge',
  'consumeHolderChallenge',
  'revokeCredential',
  'recoverCredential',
  'rotateHolderKey',
  'revokeAllSessions',
  'appendAuditEvent',
  'readAuditHistory',
  'verifyAuditHistory',
  'exportIdentity',
  'deleteIdentity',
  'createOAuthState',
  'consumeOAuthState',
  'createAuthorizationCode',
  'redeemAuthorizationCode',
  'recordIssuedToken',
  'isTokenRevoked',
  'revokeToken',
  'getConsent',
  'saveConsent',
  'revokeConsent',
  'listConsents',
  'createOidcSession',
  'getOidcSession',
  'deleteOidcSession',
  'saveOidcIdentity',
  'getOidcIdentity',
]);

export const PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES = Object.freeze([
  'durableState',
  'tenantIsolation',
  'atomicChallengeConsumption',
  'atomicCredentialLifecycle',
  'immediateRevocation',
  'crossInstanceConsistency',
  'recoverableHolderKeyBinding',
  'appendOnlyAuditReceipts',
  'verifiableAuditHistory',
  'privacyExport',
  'privacyDeletion',
  'atomicOAuthSingleUse',
  'idempotentRetries',
  'boundedStatusFreshness',
  'noDiiPersistentState',
]);

const fail = (message, code = 'PORTABLE_CREDENTIAL_AUTHORITY_INVALID') =>
  Object.assign(new TypeError(message), { code });

/**
 * Validate the external state authority without invoking it.
 * Declared guarantees are claims to be proven by live conformance evidence;
 * this validator does not treat declarations as proof of security.
 */
export function assertPortableIdentityCredentialAuthority(provider, {
  requireProductionGuarantees = false,
} = {}) {
  if (!provider || typeof provider !== 'object' || Array.isArray(provider)) {
    throw fail('A portable identity credential state-authority provider object is required.');
  }
  if (provider.contractVersion !== PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION) {
    throw fail('Portable credential state-authority contract version is missing or unsupported.',
      'PORTABLE_CREDENTIAL_AUTHORITY_VERSION_UNSUPPORTED');
  }

  const missing = PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS.filter(
    operation => typeof provider[operation] !== 'function',
  );
  if (missing.length) {
    throw fail('Portable credential state authority is missing required operations: ' + missing.join(', '));
  }

  if (requireProductionGuarantees) {
    const unproven = PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.filter(
      guarantee => provider.guarantees?.[guarantee] !== true,
    );
    if (unproven.length) {
      throw fail('Portable credential state authority has not declared required production guarantees: ' + unproven.join(', '),
        'PORTABLE_CREDENTIAL_AUTHORITY_GUARANTEES_MISSING');
    }
  }
  return provider;
}
