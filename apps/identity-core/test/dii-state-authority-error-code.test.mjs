import test from 'node:test';
import assert from 'node:assert/strict';
import { safeStateAuthorityErrorCode } from '../cloudflare/dii-state-authority-error-code.mjs';

test('State Authority diagnostics preserve only explicitly approved symbolic codes', () => {
  assert.equal(safeStateAuthorityErrorCode(new Error('TENANT_ISOLATION_VIOLATION')), 'TENANT_ISOLATION_VIOLATION');
  assert.equal(safeStateAuthorityErrorCode(new Error('AUDIT_WITNESS_FORK_DETECTED')), 'AUDIT_WITNESS_FORK_DETECTED');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_APPLICATION_OWNER_NOT_AUTHORIZED')), 'DII_APPLICATION_OWNER_NOT_AUTHORIZED');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_APPLICATION_VERSION_CONFLICT')), 'DII_APPLICATION_VERSION_CONFLICT');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_ORGANISATION_CREATE_INVALID')), 'DII_ORGANISATION_CREATE_INVALID');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_ORGANISATION_CREATE_INVALID_ORGANISATION_REFERENCE')), 'DII_ORGANISATION_CREATE_INVALID_ORGANISATION_REFERENCE');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_ORGANISATION_VERSION_CONFLICT')), 'DII_ORGANISATION_VERSION_CONFLICT');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED')), 'DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_AUTHORIZATION_POLICY_SUBJECT_INVALID')), 'DII_AUTHORIZATION_POLICY_SUBJECT_INVALID');
  assert.equal(safeStateAuthorityErrorCode(new Error('DII_SUBJECT_REFERENCE_LOOKUP_INVALID')), 'DII_SUBJECT_REFERENCE_LOOKUP_INVALID');
});

test('State Authority diagnostics redact arbitrary uppercase and private exception messages', () => {
  assert.equal(safeStateAuthorityErrorCode(new Error('CUSTOMER_PASSWORD_RESET_TOKEN')), 'UNEXPECTED_ERROR');
  assert.equal(safeStateAuthorityErrorCode(new Error('PRIVATE_DATABASE_HOST_PASSWORD')), 'UNEXPECTED_ERROR');
  assert.equal(safeStateAuthorityErrorCode(new Error('unexpected detail')), 'UNEXPECTED_ERROR');
  assert.equal(safeStateAuthorityErrorCode(null), 'UNEXPECTED_ERROR');
  assert.equal(safeStateAuthorityErrorCode({ get message() { throw new Error('private getter detail'); } }), 'UNEXPECTED_ERROR');
});
