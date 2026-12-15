import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
  PORTABLE_AUTHENTICATOR_COUNTER_POLICY,
  assertPortableIdentityCredentialAuthority,
} from '../src/portable-identity-credential-authority-contract.mjs';

function provider(overrides = {}) {
  return {
    contractVersion: PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
    ...Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS.map(name => [name, async () => ({ accepted: true })])),
    guarantees: Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.map(name => [name, true])),
    ...overrides,
  };
}

test('accepts a complete versioned portable credential state authority', () => {
  const value = provider();
  assert.equal(assertPortableIdentityCredentialAuthority(value), value);
  assert.equal(assertPortableIdentityCredentialAuthority(value, { requireProductionGuarantees: true }), value);
});

test('rejects missing, unsupported and malformed providers', () => {
  assert.throws(() => assertPortableIdentityCredentialAuthority(null), /provider object is required/);
  assert.throws(() => assertPortableIdentityCredentialAuthority({
    ...provider(),
    contractVersion: '0.9.0',
  }), { code: 'PORTABLE_CREDENTIAL_AUTHORITY_VERSION_UNSUPPORTED' });
  const incomplete = provider();
  delete incomplete.revokeCredential;
  assert.throws(() => assertPortableIdentityCredentialAuthority(incomplete), /revokeCredential/);
});

test('production mode requires every declared durability, revocation, recovery and audit guarantee', () => {
  const value = provider({ guarantees: { durableState: true, tenantIsolation: true } });
  assert.equal(assertPortableIdentityCredentialAuthority(value), value);
  assert.throws(
    () => assertPortableIdentityCredentialAuthority(value, { requireProductionGuarantees: true }),
    { code: 'PORTABLE_CREDENTIAL_AUTHORITY_GUARANTEES_MISSING' },
  );
});

test('guarantee declarations are not treated as evidence by themselves', () => {
  const value = provider();
  assert.equal(value.guarantees.immediateRevocation, true);
  assert.equal(value.guarantees.appendOnlyAuditReceipts, true);
  // Contract validation only checks the shape. Live concurrency, restart,
  // recovery, revocation and audit qualification remain separate gates.
  assert.equal(assertPortableIdentityCredentialAuthority(value), value);
});

test('publishes atomic WebAuthn credential-binding and authenticator-counter semantics', () => {
  assert.equal(PORTABLE_AUTHENTICATOR_COUNTER_POLICY.operation, 'consumeHolderChallenge');
  assert.equal(PORTABLE_AUTHENTICATOR_COUNTER_POLICY.transaction,
    'challenge-consumption-and-counter-update-atomic');
  assert.ok(PORTABLE_AUTHENTICATOR_COUNTER_POLICY.successFields.includes('authenticatorCounterMode'));
  assert.ok(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.includes('authenticatorCredentialBinding'));
  assert.ok(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.includes('authenticatorCounterPolicy'));
  assert.ok(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.includes('atomicAuthenticatorCounterUpdate'));
});

test('requires Merkle inclusion, checkpoint consistency and rollback-resistant witness guarantees', () => {
  for (const name of [
    'merkleAuditInclusionProofs',
    'auditCheckpointConsistencyProofs',
    'rollbackResistantAuditWitness',
  ]) {
    assert.ok(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.includes(name));
  }
});
