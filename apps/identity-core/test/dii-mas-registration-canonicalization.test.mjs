import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  encodeDiiMasRegistrationRequestFrame,
  normalizeDiiMasRegistrationIdentity,
} from '../src/dii-mas-registration-canonicalization.mjs';

const fixtureUrl = new URL('../contracts/dii-mas/v0.2/registration-baseline.json', import.meta.url);
const fixture = JSON.parse(await readFile(fixtureUrl, 'utf8'));

test('DII emits the exact shared owner-approved v0.2 canonical registration vector', () => {
  const values = Object.fromEntries(fixture.fields.map(field => [field.name, field.value]));
  const frame = encodeDiiMasRegistrationRequestFrame({
    tenantId: values.tenantId,
    clientId: values.clientId,
    registrationRequestRef: values.registrationRequestRef,
    identity: { email: values.email, displayName: values.displayName },
  });
  assert.equal(frame.toString('hex'), fixture.canonicalHex);
  assert.equal(frame.byteLength, fixture.canonicalByteLength);
});

test('DII and MAS v0.2 normalization preserves the approved compatibility behavior', () => {
  assert.deepEqual(normalizeDiiMasRegistrationIdentity({
    email: '  Alice@Example.COM  ',
    displayName: '  Alice Example  ',
  }), { email: 'alice@example.com', displayName: 'Alice Example' });
  assert.deepEqual(normalizeDiiMasRegistrationIdentity({
    email: 'aLiCe@example.COM',
    displayName: 'Alice  Example',
  }), { email: 'alice@example.com', displayName: 'Alice  Example' });
});

test('DII rejects controls and malformed Unicode before canonical encoding', () => {
  for (const identity of [
    { email: 'person\u0000@example.com', displayName: 'Person' },
    { email: 'person@example.com', displayName: 'Person\u007f' },
    { email: 'person\n@example.com', displayName: 'Person' },
    { email: '\ud800@example.com', displayName: 'Person' },
  ]) {
    assert.throws(() => normalizeDiiMasRegistrationIdentity(identity));
  }
});

test('DII rejects empty or invalid normalized identity attributes', () => {
  for (const identity of [
    { email: '   ', displayName: 'Person' },
    { email: 'not-an-email', displayName: 'Person' },
    { email: 'person@example.com', displayName: '   ' },
    { email: 'person@example.com', displayName: 'x'.repeat(101) },
  ]) {
    assert.throws(() => normalizeDiiMasRegistrationIdentity(identity));
  }
});

test('DII rejects unsupported fields and malformed request scope', () => {
  assert.throws(() => normalizeDiiMasRegistrationIdentity({
    email: 'person@example.com', displayName: 'Person', password: 'must-not-enter',
  }));
  assert.throws(() => encodeDiiMasRegistrationRequestFrame({
    tenantId: ' tenant-a', clientId: 'client-a', registrationRequestRef: 'req-001',
    identity: { email: 'person@example.com', displayName: 'Person' },
  }));
});


test('DII passes every shared v0.2 accepted conformance vector', () => {
  for (const vector of fixture.conformanceVectors.acceptance) {
    const frame = encodeDiiMasRegistrationRequestFrame({
      tenantId: vector.tenantId,
      clientId: vector.clientId,
      registrationRequestRef: vector.registrationRequestRef,
      identity: vector.identity,
    });
    assert.equal(frame.toString('hex'), vector.canonicalHex, vector.name);
  }
});

test('DII rejects every shared v0.2 identity and scope negative vector', () => {
  for (const vector of fixture.conformanceVectors.rejection) {
    assert.throws(() => encodeDiiMasRegistrationRequestFrame(vector), undefined, vector.name);
  }
  for (const vector of fixture.conformanceVectors.scopeRejection) {
    assert.throws(() => encodeDiiMasRegistrationRequestFrame(vector), undefined, vector.name);
  }
});
