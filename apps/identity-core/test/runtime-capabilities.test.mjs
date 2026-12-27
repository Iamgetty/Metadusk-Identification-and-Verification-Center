import test from 'node:test';
import assert from 'node:assert/strict';
import { createRuntimeCapabilityDocument, resolveRuntimeStorageMode, DII_CAPABILITY_DOCUMENT_VERSION, DII_STORAGE_MODES } from '../src/runtime-capabilities.mjs';

test('reports selected storage mode and separates availability from qualification', () => {
  const document = createRuntimeCapabilityDocument({
    storageMode: 'customer-owned', authority: 'customer', profile: 'delegated-production',
    services: { authentication: true, sessionValidation: true, rateLimiting: true },
  });
  assert.equal(document.schemaVersion, DII_CAPABILITY_DOCUMENT_VERSION);
  assert.equal(document.storage.mode, 'customer-owned');
  assert.equal(document.storage.diiOwnsDatabase, false);
  assert.equal(document.storage.stateCustody, 'customer-controlled');
  assert.equal(document.identityAuthority, 'delegated');
  assert.equal(document.capabilities['identity.authentication'].availability, 'configured');
  assert.equal(document.capabilities['identity.authentication'].assurance, 'unverified');
  assert.equal(document.capabilities['identity.proofing'].availability, 'not-configured');
  assert.equal(document.capabilities['sessions.validation'].availability, 'configured');
  assert.equal(document.qualification.status, 'not-qualified');
});

test('reports optional State Authority independently from customer storage', () => {
  const absent = createRuntimeCapabilityDocument({ storageMode: 'customer-owned' });
  assert.deepEqual(absent.stateAuthority, {
    availability: 'not-configured', assurance: 'unverified', scope: 'none',
  });
  const configured = createRuntimeCapabilityDocument({
    storageMode: 'standalone', stateAuthorityProvider: true,
  });
  assert.deepEqual(configured.stateAuthority, {
    availability: 'configured', assurance: 'unverified', scope: 'dii-identity-state-and-mas-registration',
  });
  assert.equal(configured.storage.mode, 'standalone');
  assert.equal(configured.storage.diiOwnsDatabase, false);
  assert.equal(configured.qualification.status, 'not-qualified');
});

test('only the three customer storage choices are exposed', () => {
  assert.deepEqual(DII_STORAGE_MODES, ['standalone', 'customer-owned', 'metadusk-mis', 'unselected']);
  assert.throws(() => createRuntimeCapabilityDocument({ storageMode: 'dii-state-authority' }), /IDENTITY_STORAGE_MODE/);
});

test('MIS remains explicitly not production ready', () => {
  const document = createRuntimeCapabilityDocument({ storageMode: 'metadusk-mis' });
  assert.equal(document.storage.qualification, 'not-production-ready');
});

test('storage mode is not inferred from identity authority', () => {
  const document = createRuntimeCapabilityDocument({ authority: 'metadusk' });
  assert.equal(document.storage.mode, 'unselected');
  assert.equal(document.identityAuthority, 'first-party');
});

test('rejects unknown storage and authority values', () => {
  assert.throws(() => createRuntimeCapabilityDocument({ storageMode: 'postgres' }), /IDENTITY_STORAGE_MODE/);
  assert.throws(() => createRuntimeCapabilityDocument({ authority: 'unknown' }), /Identity authority/);
});

test('reports account recovery separately from MFA recovery', () => {
  const document = createRuntimeCapabilityDocument({
    services: { mfaRecovery: true, accountRecovery: false },
  });
  assert.equal(document.capabilities['mfa.recovery'].availability, 'configured');
  assert.equal(document.capabilities['account.recovery'].availability, 'not-configured');
});

test('only explicit boolean true marks a capability configured', () => {
  const document = createRuntimeCapabilityDocument({
    services: { authentication: 'true', signing: 1, auditHistory: true },
  });
  assert.equal(document.capabilities['identity.authentication'].availability, 'not-configured');
  assert.equal(document.capabilities.signing.availability, 'not-configured');
  assert.equal(document.capabilities['audit.history'].availability, 'configured');
});

test('resolves each customer storage choice from initialized providers', () => {
  assert.equal(resolveRuntimeStorageMode({ standalone: true }), 'standalone');
  assert.equal(resolveRuntimeStorageMode({ customerIdentityProvider: true }), 'unselected');
  assert.equal(resolveRuntimeStorageMode({ customerMetadataProvider: true }), 'unselected');
  assert.equal(resolveRuntimeStorageMode({ customerIdentityProvider: true, customerMetadataProvider: true }), 'customer-owned');
  assert.equal(resolveRuntimeStorageMode({ customerOwnedDatabase: true }), 'customer-owned');
  assert.equal(resolveRuntimeStorageMode({ misProvider: true }), 'metadusk-mis');
  assert.equal(resolveRuntimeStorageMode({}), 'unselected');
});

test('rejects ambiguous combinations of customer storage choices', () => {
  assert.throws(() => resolveRuntimeStorageMode({ standalone: true, customerOwnedDatabase: true }), /Standalone storage cannot be combined/);
  assert.throws(() => resolveRuntimeStorageMode({ standalone: true, misProvider: true }), /Standalone storage cannot be combined/);
  assert.throws(() => resolveRuntimeStorageMode({ misProvider: true, customerIdentityProvider: true, customerMetadataProvider: true }), /MIS storage cannot be combined/);
  assert.throws(() => resolveRuntimeStorageMode({ misProvider: true, customerOwnedDatabase: true }), /MIS storage cannot be combined/);
});

test('reports non-durable standalone custody and unresolved custody honestly', () => {
  assert.equal(createRuntimeCapabilityDocument({ storageMode: 'standalone' }).storage.stateCustody, 'process-memory-non-durable');
  assert.equal(createRuntimeCapabilityDocument().storage.stateCustody, 'unresolved');
});
