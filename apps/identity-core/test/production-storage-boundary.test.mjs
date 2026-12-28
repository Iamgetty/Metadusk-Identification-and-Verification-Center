import test from 'node:test';
import assert from 'node:assert/strict';
import { assertProductionStorageBoundary } from '../src/production-storage-boundary.mjs';

test('first-party production permits only an explicitly customer-owned database', () => {
  assert.deepEqual(assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'postgres',
    databaseOwner: 'customer',
  }), {
    profile: 'first-party-production',
    authority: 'metadusk',
    databaseOwner: 'customer',
    diiOwnsDatabase: false,
  });
});

test('first-party production rejects DII-owned or implicit database ownership', () => {
  for (const databaseOwner of ['metadusk', undefined]) {
    assert.throws(() => assertProductionStorageBoundary({
      profile: 'first-party-production',
      authority: 'metadusk',
      persistenceMode: 'postgres',
      databaseOwner,
    }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
  }
});

test('first-party production rejects memory persistence', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'memory',
  }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
});

test('standalone production fails closed until full no-database parity is qualified', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'standalone',
    authority: 'metadusk',
    persistenceMode: 'memory',
  }), error => error.code === 'STANDALONE_PARITY_NOT_QUALIFIED');
});

test('delegated production permits customer authority without DII-owned persistence', () => {
  assert.deepEqual(assertProductionStorageBoundary({
    profile: 'delegated-production',
    authority: 'customer',
    persistenceMode: 'memory',
  }), {
    profile: 'delegated-production',
    authority: 'customer',
    databaseOwner: null,
    diiOwnsDatabase: false,
  });
});

test('delegated production rejects Metadusk authority', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'delegated-production',
    authority: 'metadusk',
    persistenceMode: 'memory',
  }), /customer identity authority/);
});

test('delegated PostgreSQL must be explicitly customer-owned', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'delegated-production',
    authority: 'customer',
    persistenceMode: 'postgres',
    databaseOwner: 'metadusk',
  }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
});


test('standalone remains blocked regardless of a supplied database owner or persistence mode', () => {
  for (const persistenceMode of ['memory', 'postgres']) {
    for (const databaseOwner of [undefined, 'customer', 'metadusk']) {
      assert.throws(() => assertProductionStorageBoundary({
        profile: 'standalone',
        authority: 'metadusk',
        persistenceMode,
        databaseOwner,
      }), error => error.code === 'STANDALONE_PARITY_NOT_QUALIFIED');
    }
  }
});

test('first-party production cannot be selected with delegated authority', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'customer',
    persistenceMode: 'postgres',
    databaseOwner: 'customer',
  }), /First-party production requires Metadusk identity authority/);
});


test('first-party standalone requires the dedicated DII State Authority and no database', () => {
  assert.deepEqual(assertProductionStorageBoundary({
    profile: 'first-party-standalone',
    authority: 'metadusk',
    persistenceMode: 'state-authority',
  }), {
    profile: 'first-party-standalone',
    authority: 'metadusk',
    databaseOwner: null,
    diiOwnsDatabase: false,
    persistenceProvider: 'dii-state-authority',
  });
});

test('first-party standalone rejects process memory, PostgreSQL and database ownership', () => {
  for (const persistenceMode of ['memory', 'postgres']) {
    for (const databaseOwner of [undefined, 'customer', 'metadusk']) {
      assert.throws(() => assertProductionStorageBoundary({
        profile: 'first-party-standalone',
        authority: 'metadusk',
        persistenceMode,
        databaseOwner,
      }), error => error.code === 'DII_STATE_AUTHORITY_REQUIRED');
    }
  }
});

test('first-party standalone rejects customer identity authority', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-standalone',
    authority: 'customer',
    persistenceMode: 'state-authority',
  }), /Metadusk identity authority/);
});
