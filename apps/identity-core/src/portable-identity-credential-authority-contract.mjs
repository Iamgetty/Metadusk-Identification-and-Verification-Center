/**
 * External state-authority contract for first-party portable identity
 * credentials in DII's database-independent deployment.
 *
 * The provider is an authenticated authority/API, not a DII-owned database.
 * It owns durable status, one-time challenge consumption, recovery state,
 * revocation and audit receipts. DII owns credential signing and verification.
 */
export const PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION = '1.2.0';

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
  'authenticatorCredentialBinding',
  'authenticatorCounterPolicy',
  'atomicAuthenticatorCounterUpdate',
  'appendOnlyAuditReceipts',
  'verifiableAuditHistory',
  'merkleAuditInclusionProofs',
  'auditCheckpointConsistencyProofs',
  'rollbackResistantAuditWitness',
  'privacyExport',
  'privacyDeletion',
  'atomicOAuthSingleUse',
  'idempotentRetries',
  'boundedStatusFreshness',
  'noDiiPersistentState',
]);


/**
 * Required semantics for consumeHolderChallenge():
 * - Atomically bind the presented assertion to the registered credential ID
 *   and registered public key, consume the single-use challenge, and update
 *   authenticator counter state in one durable transaction.
 * - When both the stored and presented signCount are non-zero, the new value
 *   MUST be strictly greater than the stored value; otherwise reject.
 * - A zero signCount means the authenticator does not provide a usable counter.
 *   It is not evidence of monotonicity; use challenge single-use and signature
 *   verification, and report counterMode="zero-counter".
 * - A successful response MUST include authenticatorCredentialBound=true,
 *   authenticatorCounterAccepted=true, and counterMode "monotonic" or
 *   "zero-counter". Non-zero presented counters require "monotonic".
 * - Challenge consumption and counter update must commit atomically. A failed
 *   comparison must not consume the challenge or change stored counter state.
 */
export const PORTABLE_AUTHENTICATOR_COUNTER_POLICY = Object.freeze({
  operation: 'consumeHolderChallenge',
  credentialBinding: 'registered-credential-id-and-public-key',
  nonZeroCounter: 'strictly-increasing-when-previous-and-presented-are-non-zero',
  zeroCounter: 'unsupported-zero-counter; challenge-single-use-and-signature-only',
  transaction: 'challenge-consumption-and-counter-update-atomic',
  successFields: Object.freeze([
    'authenticatorCredentialBound',
    'authenticatorCounterAccepted',
    'authenticatorCounterMode',
  ]),
});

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
