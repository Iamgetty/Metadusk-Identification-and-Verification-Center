import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION,
  CUSTOMER_CREDENTIAL_SECRET_STORE_OPERATIONS,
  validateCustomerCredentialSecretStore,
} from '../src/customer-credential-secret-store.mjs';

test('requires a separately versioned secret-verifier authority', () => {
  const provider = Object.fromEntries(CUSTOMER_CREDENTIAL_SECRET_STORE_OPERATIONS.map(name => [
    name, async () => true,
  ]));
  provider.contractVersion = CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION;
  assert.equal(validateCustomerCredentialSecretStore(provider).contractVersion,
    CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION);
});

test('fails closed when a secret-provider lifecycle operation is absent', () => {
  const provider = { contractVersion: CUSTOMER_CREDENTIAL_SECRET_STORE_CONTRACT_VERSION };
  assert.throws(() => validateCustomerCredentialSecretStore(provider),
    /missing required operations/);
});

test('rejects an unversioned or incompatible provider', () => {
  assert.throws(() => validateCustomerCredentialSecretStore({
    contractVersion: '0.9.0',
  }), /supported customer credential secret-store provider/);
});
