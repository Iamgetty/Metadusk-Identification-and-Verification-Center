/**
 * Production storage-boundary checks for DII.
 *
 * DII itself never owns a database. Production PostgreSQL may only be a
 * customer-selected database. The current in-memory standalone runtime is a
 * preview/development implementation, not a qualified full-parity product.
 */

export function assertProductionStorageBoundary({
  profile,
  authority,
  persistenceMode,
  databaseOwner,
  ephemeralPreview = false,
}) {
  if (!['delegated-production', 'first-party-production', 'standalone'].includes(profile)) {
    throw new TypeError('A supported DII production profile is required.');
  }

  if (profile === 'standalone') {
    const error = new Error(
      'The no-database standalone runtime is not yet qualified for full identification parity; production startup is blocked until the portable-credential identity, MFA/recovery, lifecycle, revocation and audit contracts are implemented and conformance-tested.',
    );
    error.code = 'STANDALONE_PARITY_NOT_QUALIFIED';
    throw error;
  }

  if (profile === 'first-party-production') {
    if (authority !== 'metadusk') {
      throw new TypeError('First-party production requires Metadusk identity authority.');
    }
    if (ephemeralPreview || persistenceMode !== 'postgres' || databaseOwner !== 'customer') {
      const error = new Error(
        'First-party production must use an explicitly selected customer-owned database until the full no-database first-party credential model is qualified; DII-owned PostgreSQL is forbidden.',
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
      'DII cannot own or provision a production database. PostgreSQL must be explicitly customer-owned and connected through the customer database contract.',
    );
    error.code = 'DII_DATABASE_OWNERSHIP_FORBIDDEN';
    throw error;
  }

  return Object.freeze({
    profile,
    authority,
    storageMode: persistenceMode === 'postgres' ? 'customer-database' : 'standalone-no-database',
    databaseOwner: persistenceMode === 'postgres' ? 'customer' : null,
    diiOwnsDatabase: false,
  });
}
