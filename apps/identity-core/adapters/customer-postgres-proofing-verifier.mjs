/**
 * Adapts customer-owned PostgreSQL proofing decisions to the portable
 * credential service's external proofing-verifier contract.
 *
 * The repository rechecks the customer's lifecycle authority on every lookup;
 * this adapter has no cache and never treats an evidence reference as proof by
 * itself.
 */
export function createCustomerPostgresProofingVerifier({ repository } = {}) {
  if (!repository || typeof repository.verifyEvidenceReference !== 'function') {
    throw new TypeError('A customer PostgreSQL proofing-decision repository is required.');
  }
  return Object.freeze({
    async verify({ tenantId, proofingReference } = {}) {
      if (typeof tenantId !== 'string' || typeof proofingReference !== 'string') {
        return Object.freeze({ verified: false });
      }
      return repository.verifyEvidenceReference({
        tenantId,
        evidenceRef: proofingReference,
      });
    },
  });
}
