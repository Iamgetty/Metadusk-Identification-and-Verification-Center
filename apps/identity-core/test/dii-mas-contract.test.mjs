import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  DII_MAS_CONTRACT_SCHEMA_SOURCE,
  assertValidIdentityRegistrationRequest,
  validateDiiMasMessage,
  validateIdentityRegistrationRequest,
  validateIdentityRegistrationResponse,
} from '../src/dii-mas-contract.mjs';

const schemaPath = new URL('../contracts/dii-mas/v0.1/messages.schema.json', import.meta.url);
const schemaBytes = readFileSync(schemaPath);
const expectedRequest = {
  contractVersion: '0.1',
  tenantId: 'tenant_01',
  clientId: 'client_01',
  principalType: 'person',
  registrationRequestRef: 'reg_01',
  identity: { email: 'user@example.com', displayName: 'Example User' },
};

test('pins the exact MAS-owned DII–MAS v0.1 schema snapshot', () => {
  const gitBlob = createHash('sha1')
    .update(Buffer.from(`blob ${schemaBytes.length}\0`, 'utf8'))
    .update(schemaBytes)
    .digest('hex');
  assert.equal(gitBlob, '2712c4102e2e54a75edf805489ae6947c6d01ae1');
  assert.equal(DII_MAS_CONTRACT_SCHEMA_SOURCE.gitBlobSha, gitBlob);
  assert.equal(DII_MAS_CONTRACT_SCHEMA_SOURCE.contractVersion, '0.1');
  assert.equal(DII_MAS_CONTRACT_SCHEMA_SOURCE.commit, '4a39079e70ba391d5972a708e3e6fd6c3e2b2226');
});

test('accepts a canonical credential-free MAS identity-registration request', () => {
  assert.equal(validateIdentityRegistrationRequest(expectedRequest).valid, true);
  assert.equal(assertValidIdentityRegistrationRequest(expectedRequest), expectedRequest);
});

test('rejects credential material and undeclared properties at both request levels', () => {
  const topLevel = validateIdentityRegistrationRequest({ ...expectedRequest, password: 'do-not-leak-this' });
  assert.equal(topLevel.valid, false);
  assert.ok(topLevel.errors.some((error) => error.keyword === 'additionalProperties'));
  assert.equal(JSON.stringify(topLevel.errors).includes('do-not-leak-this'), false);

  const nested = validateIdentityRegistrationRequest({
    ...expectedRequest,
    identity: { ...expectedRequest.identity, passwordHash: 'sensitive-verifier' },
  });
  assert.equal(nested.valid, false);
  assert.ok(nested.errors.some((error) => error.path === '$.identity.passwordHash'));
  assert.equal(JSON.stringify(nested.errors).includes('sensitive-verifier'), false);
});

test('rejects malformed registration attributes and wrong contract versions', () => {
  for (const request of [
    { ...expectedRequest, contractVersion: '0.2' },
    { ...expectedRequest, tenantId: '' },
    { ...expectedRequest, clientId: '' },
    { ...expectedRequest, registrationRequestRef: '' },
    { ...expectedRequest, principalType: 'organisation' },
    { ...expectedRequest, identity: { ...expectedRequest.identity, email: 'not-an-email' } },
    { ...expectedRequest, identity: { ...expectedRequest.identity, displayName: '' } },
    { ...expectedRequest, identity: { ...expectedRequest.identity, displayName: 'x'.repeat(101) } },
  ]) {
    assert.equal(validateIdentityRegistrationRequest(request).valid, false);
  }
});

test('accepts successful DII registration responses with both DII-issued references', () => {
  for (const status of ['created', 'already_processed']) {
    assert.equal(validateIdentityRegistrationResponse({
      contractVersion: '0.1', tenantId: 'tenant_01', clientId: 'client_01',
      registrationRequestRef: 'reg_01', status, principalRef: 'principal_01', subjectRef: 'subject_01',
    }).valid, true);
  }
});

test('conflict and rejected responses cannot disclose existing identity references', () => {
  for (const status of ['conflict', 'rejected']) {
    const response = {
      contractVersion: '0.1', tenantId: 'tenant_01', clientId: 'client_01',
      registrationRequestRef: 'reg_01', status,
    };
    assert.equal(validateIdentityRegistrationResponse(response).valid, true);
    assert.equal(validateIdentityRegistrationResponse({ ...response, subjectRef: 'existing_subject' }).valid, false);
    assert.equal(validateIdentityRegistrationResponse({ ...response, principalRef: 'existing_principal' }).valid, false);
  }
  assert.equal(validateIdentityRegistrationResponse({
    contractVersion: '0.1', tenantId: 'tenant_01', clientId: 'client_01',
    registrationRequestRef: 'reg_01', status: 'created', subjectRef: 'subject_01',
  }).valid, false);
});

test('generic validator enforces all message branches and conditional constraints', () => {
  const activeSubject = { contractVersion: '0.1', tenantId: 'tenant_01', status: 'active', subjectRef: 'subject_01' };
  const missingSubject = { contractVersion: '0.1', tenantId: 'tenant_01', status: 'active' };
  const hiddenSubject = { contractVersion: '0.1', tenantId: 'tenant_01', status: 'not_found', subjectRef: 'subject_01' };
  assert.equal(validateDiiMasMessage(activeSubject).valid, true);
  assert.equal(validateDiiMasMessage(missingSubject).valid, false);
  assert.equal(validateDiiMasMessage(hiddenSubject).valid, false);

  const deny = {
    contractVersion: '0.1', decision: 'deny', tenantId: 'tenant_01', subjectRef: 'subject_01',
    clientId: 'client_01', resource: 'resource_01', audience: 'audience_01', grantedScopes: [],
    policyVersion: 'policy_1', evaluatedAt: '2026-12-17T12:00:00Z', expiresAt: '2026-12-17T12:00:30Z',
  };
  assert.equal(validateDiiMasMessage(deny).valid, true);
  assert.equal(validateDiiMasMessage({ ...deny, grantedScopes: ['admin'] }).valid, false);
});

test('assertion failures use a stable code and never echo message values', () => {
  assert.throws(() => assertValidIdentityRegistrationRequest({
    ...expectedRequest, password: 'private-password-value',
  }), (error) => {
    assert.equal(error.code, 'DII_MAS_CONTRACT_INVALID');
    assert.equal(String(error).includes('private-password-value'), false);
    return true;
  });
});
