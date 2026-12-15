/**
 * Separate customer-controlled secret-verifier authority.
 *
 * This provider owns client/service credential verifiers. MIS may hold only
 * public registry metadata and opaque credential/version references; it must
 * never receive raw secrets, hashes, salts, verifier records or MFA material.
 */
export const CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION = '1.0.0';

export const CUSTOMER_CREDENTIAL_SECRET_STORE_OPERATIONS = Object.freeze([
  'healthCheck',
  'createCredential',
  'verifyCredential',
  'prepareRotation',
  'commitRotation',
  'abortRotation',
  'revokeCredential',
  'getCredentialVersion',
]);

const fail = message => new TypeError(message);

export function validateCustomerCredentialSecretStore(provider) {
  if (!provider || typeof provider !== 'object' || Array.isArray(provider) ||
      provider.contractVersion !== CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION) {
    throw fail('A supported customer credential secret-store provider is required.');
  }
  const missing = CUSTOMER_CREDENTIAL_SECRET_STORE_OPERATIONS.filter(name =>
    typeof provider[name] !== 'function');
  if (missing.length) {
    throw fail('Customer credential secret store is missing required operations: ' + missing.join(', '));
  }
  return Object.freeze({ contractVersion: CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION });
}
