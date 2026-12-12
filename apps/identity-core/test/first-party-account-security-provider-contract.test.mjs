import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createFirstPartyAccountSecurityService } from '../src/first-party-account-security.mjs';
import {
  assertFirstPartyAccountSecurityProvider,
  FIRST_PARTY_ACCOUNT_SECURITY_CONTRACT_VERSION,
  FIRST_PARTY_ACCOUNT_SECURITY_OPERATIONS,
  FIRST_PARTY_ACCOUNT_SECURITY_GUARANTEES,
} from '../src/first-party-account-security-provider-contract.mjs';

function provider() {
  return Object.fromEntries([
    ['contractVersion', FIRST_PARTY_ACCOUNT_SECURITY_CONTRACT_VERSION],
    ...FIRST_PARTY_ACCOUNT_SECURITY_OPERATIONS.map(operation => [operation, async () => true]),
  ]);
}

test('first-party account-security contract accepts a complete versioned provider', () => {
  const candidate = provider();
  assert.equal(assertFirstPartyAccountSecurityProvider(candidate), candidate);
});

test('first-party account-security contract rejects an absent provider', () => {
  assert.throws(
    () => assertFirstPartyAccountSecurityProvider(null),
    error => error.code === 'ACCOUNT_SECURITY_PROVIDER_INVALID',
  );
});

test('first-party account-security contract rejects an unversioned or incompatible provider', () => {
  const candidate = provider();
  delete candidate.contractVersion;
  assert.throws(
    () => assertFirstPartyAccountSecurityProvider(candidate),
    error => error.code === 'ACCOUNT_SECURITY_PROVIDER_VERSION_UNSUPPORTED',
  );
  candidate.contractVersion = '2.0.0';
  assert.throws(
    () => assertFirstPartyAccountSecurityProvider(candidate),
    error => error.code === 'ACCOUNT_SECURITY_PROVIDER_VERSION_UNSUPPORTED',
  );
});

test('first-party account-security contract fails closed on missing operations', () => {
  const candidate = provider();
  delete candidate.completeMfaLogin;
  assert.throws(
    () => assertFirstPartyAccountSecurityProvider(candidate),
    error => error.code === 'ACCOUNT_SECURITY_PROVIDER_INVALID' &&
      error.message.includes('completeMfaLogin'),
  );
});

test('production validation requires every explicit security guarantee', () => {
  const candidate = provider();
  candidate.guarantees = Object.fromEntries(
    FIRST_PARTY_ACCOUNT_SECURITY_GUARANTEES.map(guarantee => [guarantee, true]),
  );
  assert.equal(assertFirstPartyAccountSecurityProvider(candidate, {
    requireProductionGuarantees: true,
  }), candidate);

  candidate.guarantees.atomicSingleUse = false;
  assert.throws(
    () => assertFirstPartyAccountSecurityProvider(candidate, {
      requireProductionGuarantees: true,
    }),
    error => error.code === 'ACCOUNT_SECURITY_PROVIDER_GUARANTEES_MISSING' &&
      error.message.includes('atomicSingleUse'),
  );
});

test('contract validation does not invoke provider operations or health checks', () => {
  let calls = 0;
  const candidate = provider();
  for (const operation of FIRST_PARTY_ACCOUNT_SECURITY_OPERATIONS) {
    candidate[operation] = async () => { calls += 1; return true; };
  }
  assertFirstPartyAccountSecurityProvider(candidate);
  assert.equal(calls, 0);
});


test('built-in PostgreSQL adapter declares the production guarantees required by the loader', () => {
  const candidate = createFirstPartyAccountSecurityService({
    pool: { async query() { return { rows: [], rowCount: 0 }; } },
    identityRepository: {},
    sessions: {},
    encryptionKey: randomBytes(32),
    emailDelivery: {
      async sendPasswordReset() {},
      async sendEmailVerification() {},
      async healthCheck() { return true; },
    },
  });
  assert.equal(assertFirstPartyAccountSecurityProvider(candidate, {
    requireProductionGuarantees: true,
  }), candidate);
  assert.equal(Object.isFrozen(candidate.guarantees), true);
  assert.deepEqual(candidate.guarantees, Object.fromEntries(
    FIRST_PARTY_ACCOUNT_SECURITY_GUARANTEES.map(guarantee => [guarantee, true]),
  ));
});
