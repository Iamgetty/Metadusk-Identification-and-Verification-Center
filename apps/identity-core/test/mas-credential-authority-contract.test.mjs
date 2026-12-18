import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertMasCredentialAuthority,
  MAS_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  MAS_CREDENTIAL_AUTHORITY_OPERATIONS,
} from '../src/mas-credential-authority-contract.mjs';

function provider(overrides = {}) {
  return {
    contractVersion: MAS_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
    guarantees: {},
    ...Object.fromEntries(MAS_CREDENTIAL_AUTHORITY_OPERATIONS.map(name => [name, async () => ({})])),
    ...overrides,
  };
}

test('accepts a complete MAS-owned credential and session authority adapter', () => {
  assert.equal(assertMasCredentialAuthority(provider()), provider().constructor === Object ? provider() !== null : false);
});

test('rejects absent or unsupported authority versions', () => {
  assert.throws(() => assertMasCredentialAuthority(null), { code: 'MAS_CREDENTIAL_AUTHORITY_INVALID' });
  assert.throws(() => assertMasCredentialAuthority(provider({ contractVersion: '0.9.0' })),
    { code: 'MAS_CREDENTIAL_AUTHORITY_VERSION_UNSUPPORTED' });
});

test('fails closed when any credential or session operation is missing', () => {
  const incomplete = provider();
  delete incomplete.authenticate;
  assert.throws(() => assertMasCredentialAuthority(incomplete), /authenticate/);
  const missingReset = provider();
  delete missingReset.completePasswordReset;
  assert.throws(() => assertMasCredentialAuthority(missingReset), /completePasswordReset/);
});

test('does not treat declared production guarantees as proof by default', () => {
  const adapter = provider();
  assert.equal(assertMasCredentialAuthority(adapter), adapter);
  assert.throws(() => assertMasCredentialAuthority(adapter, { requireProductionGuarantees: true }),
    { code: 'MAS_CREDENTIAL_AUTHORITY_GUARANTEES_MISSING' });
});

test('requires explicit production guarantee declarations when requested', () => {
  const guarantees = [
    'durableCredentials', 'durableSessions', 'tenantIsolation',
    'atomicCredentialLifecycle', 'immediateRevocation',
    'crossInstanceConsistency', 'replayProtection', 'auditReceipts',
  ];
  const adapter = provider({ guarantees: Object.fromEntries(guarantees.map(name => [name, true])) });
  assert.equal(assertMasCredentialAuthority(adapter, { requireProductionGuarantees: true }), adapter);
});
