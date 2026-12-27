import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION,
  DII_IDENTITY_STATE_AUTHORITY_OPERATIONS,
  DII_IDENTITY_STATE_AUTHORITY_GUARANTEES,
  assertDiiIdentityStateAuthority,
  assertNoMasAuthenticationMaterial,
} from '../src/dii-identity-state-authority-contract.mjs';

function provider(overrides = {}) {
  return {
    contractVersion: DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION,
    ...Object.fromEntries(DII_IDENTITY_STATE_AUTHORITY_OPERATIONS.map(
      operation => [operation, async () => ({ accepted: true })],
    )),
    guarantees: Object.fromEntries(DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.map(
      guarantee => [guarantee, true],
    )),
    ...overrides,
  };
}

test('accepts the complete versioned DII identity-state contract', () => {
  const value = provider();
  assert.equal(assertDiiIdentityStateAuthority(value), value);
  assert.equal(assertDiiIdentityStateAuthority(value, { requireProductionGuarantees: true }), value);
});

test('rejects missing provider, unsupported versions and incomplete operation sets', () => {
  assert.throws(() => assertDiiIdentityStateAuthority(null), /provider object is required/);
  assert.throws(() => assertDiiIdentityStateAuthority({
    ...provider(), contractVersion: '0.0.9',
  }), { code: 'DII_IDENTITY_STATE_AUTHORITY_VERSION_UNSUPPORTED' });
  const incomplete = provider();
  delete incomplete.bindProofingDecision;
  assert.throws(() => assertDiiIdentityStateAuthority(incomplete), /bindProofingDecision/);
});

test('requires all durability, tenant, lifecycle, audit and privacy guarantees in production mode', () => {
  const value = provider({ guarantees: { durableState: true, strictTenantIsolation: true } });
  assert.equal(assertDiiIdentityStateAuthority(value), value);
  assert.throws(
    () => assertDiiIdentityStateAuthority(value, { requireProductionGuarantees: true }),
    { code: 'DII_IDENTITY_STATE_AUTHORITY_GUARANTEES_MISSING' },
  );
});

test('contract excludes MAS authentication operations and keeps the DII/MAS boundary explicit', () => {
  for (const forbidden of [
    'storePassword', 'enrollMfa', 'createAuthenticationSession',
    'issueAccessToken', 'rotateRefreshToken', 'getJwksPrivateKey',
  ]) {
    assert.equal(DII_IDENTITY_STATE_AUTHORITY_OPERATIONS.includes(forbidden), false);
  }
  assert.ok(DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.includes('noMasCredentialMaterial'));
  assert.ok(DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.includes('noMasSessionOrTokenMaterial'));
});

test('rejects MAS authentication material recursively before persistence', () => {
  assert.equal(assertNoMasAuthenticationMaterial({
    tenantId: 'tenant-a',
    identity: { subjectRef: 'subject-a', profile: { displayName: 'Example' } },
  }).tenantId, 'tenant-a');

  for (const value of [
    { password: 'secret' },
    { identity: { passwordVerifier: 'secret' } },
    { factors: [{ mfaSeed: 'secret' }] },
    { metadata: { recoverySecret: 'secret' } },
    { session: { refreshToken: 'secret' } },
    { signing: { privateKey: 'secret' } },
    { password_hash: 'secret' },
    { tokens: { refresh_token_hash: 'secret' } },
    { mfa_secret: 'secret' },
    { authenticationSession: { sessionId: 'id' } },
  ]) {
    assert.throws(
      () => assertNoMasAuthenticationMaterial(value),
      { code: 'DII_MAS_AUTHENTICATION_MATERIAL_FORBIDDEN' },
    );
  }
});

test('rejects credential material even when nested in arrays', () => {
  assert.throws(
    () => assertNoMasAuthenticationMaterial({ records: [{ nested: [{ totpSecret: 'secret' }] }] }),
    { code: 'DII_MAS_AUTHENTICATION_MATERIAL_FORBIDDEN' },
  );
});
