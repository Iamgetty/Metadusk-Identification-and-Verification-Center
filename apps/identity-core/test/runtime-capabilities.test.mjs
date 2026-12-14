import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createRuntimeCapabilityDocument,
  DII_CAPABILITY_DOCUMENT_VERSION,
} from '../src/runtime-capabilities.mjs';

test('capability discovery reports selected storage mode without claiming DII database ownership', () => {
  const document = createRuntimeCapabilityDocument({
    storageMode: 'customer-owned',
    authority: 'customer',
    profile: 'delegated-production',
    services: { authentication: true, sessionValidation: true, rateLimiting: true },
  });

  assert.equal(document.schemaVersion, DII_CAPABILITY_DOCUMENT_VERSION);
  assert.equal(document.storage.mode, 'customer-owned');
  assert.equal(document.storage.diiOwnsDatabase, false);
  assert.equal(document.identityAuthority, 'delegated');
  assert.equal(document.capabilities['identity.authentication'].availability, 'configured');
  assert.equal(document.capabilities['identity.proofing'].availability, 'not-configured');
  assert.equal(document.capabilities['sessions.validation'].availability, 'configured');
  assert.equal(document.qualification.status, 'not-qualified');
});

test('MIS selection is explicitly reported as not production ready', () => {
  const document = createRuntimeCapabilityDocument({ storageMode: 'metadusk-mis' });
  assert.equal(document.storage.qualification, 'not-production-ready');
  assert.equal(document.qualification.status, 'not-qualified');
});

test('unselected storage is not inferred from identity authority', () => {
  const document = createRuntimeCapabilityDocument({ authority: 'metadusk' });
  assert.equal(document.storage.mode, 'unselected');
  assert.equal(document.identityAuthority, 'first-party');
});

test('unknown storage modes and authority models are rejected', () => {
  assert.throws(() => createRuntimeCapabilityDocument({ storageMode: 'postgres' }), /IDENTITY_STORAGE_MODE/);
  assert.throws(() => createRuntimeCapabilityDocument({ authority: 'unknown' }), /Identity authority/);
});

test('capability availability accepts only explicit true values', () => {
  const document = createRuntimeCapabilityDocument({
    services: { authentication: 'true', signing: 1, auditHistory: true },
  });
  assert.equal(document.capabilities['identity.authentication'].availability, 'not-configured');
  assert.equal(document.capabilities.signing.availability, 'not-configured');
  assert.equal(document.capabilities['audit.history'].availability, 'configured');
});
