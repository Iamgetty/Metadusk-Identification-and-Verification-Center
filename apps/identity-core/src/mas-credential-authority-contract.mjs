/**
 * MAS-owned credential and session authority contract.
 *
 * DII may retain identity profile/authority records, but must not accept,
 * hash, persist, verify, recover, or issue password credentials or login
 * sessions. MAS is the sole credential and session authority.
 *
 * This module validates adapter shape only. It does not prove transport
 * authentication, tenant isolation, durability, or production conformance.
 */
export const MAS_CREDENTIAL_AUTHORITY_CONTRACT_VERSION = '1.0.0';

export const MAS_CREDENTIAL_AUTHORITY_OPERATIONS = Object.freeze([
  'healthCheck',
  'registerIdentity',
  'authenticate',
  'createSession',
  'authenticateSession',
  'revokeSession',
  'revokeAllSessions',
  'verifyReauthentication',
  'requestPasswordReset',
  'completePasswordReset',
  'revokeIdentityCredentials',
]);

const fail = (message, code = 'MAS_CREDENTIAL_AUTHORITY_INVALID') =>
  Object.assign(new TypeError(message), { code });

export function assertMasCredentialAuthority(provider, {
  requireProductionGuarantees = false,
} = {}) {
  if (!provider || typeof provider !== 'object' || Array.isArray(provider)) {
    throw fail('A MAS credential-authority provider object is required.');
  }
  if (provider.contractVersion !== MAS_CREDENTIAL_AUTHORITY_CONTRACT_VERSION) {
    throw fail('MAS credential-authority contract version is missing or unsupported.',
      'MAS_CREDENTIAL_AUTHORITY_VERSION_UNSUPPORTED');
  }
  const missing = MAS_CREDENTIAL_AUTHORITY_OPERATIONS.filter(
    operation => typeof provider[operation] !== 'function',
  );
  if (missing.length) {
    throw fail('MAS credential authority is missing required operations: ' + missing.join(', '));
  }
  if (requireProductionGuarantees) {
    const required = [
      'durableCredentials', 'durableSessions', 'tenantIsolation',
      'atomicCredentialLifecycle', 'immediateRevocation',
      'crossInstanceConsistency', 'replayProtection', 'auditReceipts',
    ];
    const unproven = required.filter(name => provider.guarantees?.[name] !== true);
    if (unproven.length) {
      throw fail('MAS credential authority has not declared required production guarantees: ' + unproven.join(', '),
        'MAS_CREDENTIAL_AUTHORITY_GUARANTEES_MISSING');
    }
  }
  return provider;
}
