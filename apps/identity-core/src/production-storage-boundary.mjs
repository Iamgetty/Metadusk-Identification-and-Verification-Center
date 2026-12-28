/**
 * Production storage-boundary checks for DII.
 *
 * DII itself never owns a database. PostgreSQL is permitted only when it is
 * explicitly selected and owned by the customer. The no-database standalone
 * profile remains blocked until it passes full capability-parity qualification.
 */
export function assertProductionStorageBoundary({
  profile,
  authority,
  persistenceMode,
  databaseOwner,
}) {
  if (!['delegated-production', 'first-party-production', 'first-party-standalone', 'standalone'].includes(profile)) {
    throw new TypeError('A supported DII production profile is required.');
  }

  if (profile === 'standalone') {
    const error = new Error(
      'The no-database standalone runtime is not qualified for full identity parity; production startup is blocked until registration, proofing, authentication, MFA/recovery, lifecycle, sessions/revocation, OAuth/OIDC, audit and privacy operations pass conformance.',
    );
    error.code = 'STANDALONE_PARITY_NOT_QUALIFIED';
    throw error;
  }

  if (profile === 'first-party-standalone') {
    if (authority !== 'metadusk') {
      throw new TypeError('First-party standalone requires Metadusk identity authority.');
    }
    if (persistenceMode !== 'state-authority' || databaseOwner !== undefined) {
      const error = new Error(
        'First-party standalone requires the dedicated DII State Authority as its only durable persistence provider; PostgreSQL and process-local persistence are forbidden.',
      );
      error.code = 'DII_STATE_AUTHORITY_REQUIRED';
      throw error;
    }
    return Object.freeze({
      profile,
      authority,
      databaseOwner: null,
      diiOwnsDatabase: false,
      persistenceProvider: 'dii-state-authority',
    });
  }

  if (profile === 'first-party-production') {
    if (authority !== 'metadusk') {
      throw new TypeError('First-party production requires Metadusk identity authority.');
    }
    if (persistenceMode !== 'postgres' || databaseOwner !== 'customer') {
      const error = new Error(
        'First-party production requires an explicitly customer-owned database until the full no-database first-party profile is qualified; DII-owned PostgreSQL is forbidden.',
      );
      error.code = 'DII_DATABASE_OWNERSHIP_FORBIDDEN';
      throw error;
    }
  }

  if (profile === 'delegated-production' && authority !== 'customer') {
    throw new TypeError('Delegated production requires customer identity authority.');
  }

  if (persistenceMode === 'postgres' && databaseOwner !== 'customer') {
    const error = new Error(
      'DII cannot own or provision a production database. PostgreSQL must be explicitly customer-owned.',
    );
    error.code = 'DII_DATABASE_OWNERSHIP_FORBIDDEN';
    throw error;
  }

  return Object.freeze({
    profile,
    authority,
    databaseOwner: persistenceMode === 'postgres' ? 'customer' : null,
    diiOwnsDatabase: false,
  });
}
