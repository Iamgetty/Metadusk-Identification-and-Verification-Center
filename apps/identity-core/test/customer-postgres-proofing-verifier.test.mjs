import test from 'node:test';
import assert from 'node:assert/strict';
import { createCustomerPostgresProofingVerifier } from '../adapters/customer-postgres-proofing-verifier.mjs';

test('maps portable proofing references to tenant-scoped customer PostgreSQL evidence lookups', async () => {
  const calls = [];
  const result = Object.freeze({
    verified: true,
    tenantId: 'tenant-a',
    proofingReference: 'evidence-reference-0001',
    subject: 'subject-reference-0001',
    assuranceLevel: 'substantial',
    verifiedAt: 1_800_000_000_000,
  });
  const verifier = createCustomerPostgresProofingVerifier({
    repository: {
      async verifyEvidenceReference(input) {
        calls.push(input);
        return result;
      },
    },
  });
  assert.equal(await verifier.verify({
    tenantId: 'tenant-a',
    proofingReference: 'evidence-reference-0001',
  }), result);
  assert.deepEqual(calls, [{
    tenantId: 'tenant-a',
    evidenceRef: 'evidence-reference-0001',
  }]);
});

test('does not accept malformed proofing input as verified', async () => {
  let called = false;
  const verifier = createCustomerPostgresProofingVerifier({
    repository: {
      async verifyEvidenceReference() { called = true; return { verified: true }; },
    },
  });
  assert.deepEqual(await verifier.verify({ tenantId: null, proofingReference: 'evidence-reference-0001' }),
    { verified: false });
  assert.equal(called, false);
});

test('requires a repository with a lifecycle-aware proofing lookup', () => {
  assert.throws(() => createCustomerPostgresProofingVerifier(), /repository is required/);
  assert.throws(() => createCustomerPostgresProofingVerifier({ repository: {} }),
    /repository is required/);
});
