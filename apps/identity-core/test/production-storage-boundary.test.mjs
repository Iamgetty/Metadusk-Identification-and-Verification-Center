import test from 'node:test';
import assert from 'node:assert/strict';
import { assertProductionStorageBoundary } from '../src/production-storage-boundary.mjs';

test('first-party production accepts only an explicitly customer-owned PostgreSQL database', () => {
  const result = assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'postgres',
    databaseOwner: 'customer',
  });
  assert.deepEqual(result, {
    profile: 'first-party-production',
    authority: 'metadusk',
    storageMode: 'customer-database',
    databaseOwner: 'customer',
    diiOwnsDatabase: false,
  });
});

test('first-party production rejects a DII-owned database', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'postgres',
    databaseOwner: 'metadusk',
  }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
});

test('first-party production rejects implicit database ownership', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'postgres',
    databaseOwner: undefined,
  }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
});

test('first-party production does not treat process memory as a qualified no-database implementation', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'first-party-production',
    authority: 'metadusk',
    persistenceMode: 'memory',
    databaseOwner: undefined,
  }), error => error.code === 'DII_DATABASE_OWNERSHIP_FORBIDDEN');
});

test('standalone production fails closed until full no-database parity is qualified', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'standalone',
    authority: 'customer',
    persistenceMode: 'memory',
  }), error => error.code === 'STANDALONE_PARITY_NOT_QUALIFIED');
});

test('delegated production requires customer authority and does not claim a DII database', () => {
  const result = assertProductionStorageBoundary({
    profile: 'delegated-production',
    authority: 'customer',
    persistenceMode: 'memory',
  });
  assert.equal(result.storageMode, 'standalone-no-database');
  assert.equal(result.diiOwnsDatabase, false);
});

test('delegated production rejects Metadusk authority', () => {
  assert.throws(() => assertProductionStorageBoundary({
    profile: 'delegated-production',
    authority: 'metadusk',
    persistenceMode: 'memory',
  }), /customer identity authority/);
});
