import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

const request = {
  contractVersion: '0.1',
  tenantId: 'tenant-test',
  clientId: 'client-test',
  principalType: 'person',
  registrationRequestRef: 'request-error-boundary-001',
  identity: { email: 'person@example.test', displayName: 'Test Person' },
};

test('MAS registration upstream failures return a generic 5xx body and allowlisted request telemetry', async t => {
  const secretDiagnostic = 'upstream-private-database-host-password-token';
  const records = [];
  const adapter = {
    async authenticateTransport() { return true; },
    async verifySignedRequest() { return { async assertOperationAllowed() {} }; },
    async registerIdentity() {
      throw Object.assign(new Error(secretDiagnostic), {
        code: 'CUSTOMER_IDENTITY_PROVIDER_UNAVAILABLE',
        status: 503,
      });
    },
    async signResponse() {
      throw new Error('must not sign an unsuccessful registration response');
    },
  };
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {},
    diiMasRegistrationHttpAdapter: adapter,
    logger(record) { records.push(record); },
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())));

  const response = await fetch('http://127.0.0.1:' + server.address().port + '/v1/mas/identities', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(request),
  });
  assert.equal(response.status, 503);
  const body = await response.text();
  assert.match(body, /internal_error/);
  assert.doesNotMatch(body, new RegExp(secretDiagnostic));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(records.length, 1);
  assert.deepEqual(Object.keys(records[0]).sort(), ['durationMs', 'event', 'method', 'requestId', 'statusCode']);
  assert.doesNotMatch(JSON.stringify(records), new RegExp(secretDiagnostic));
});

test('client-status exceptions return a fixed message instead of upstream diagnostics', async t => {
  const secretDiagnostic = 'private-validation-store-host-user-password';
  const server = createIdentityHttpServer({
    identityService: {
      async register() {
        throw Object.assign(new Error(secretDiagnostic), {
          code: 'INVALID_EMAIL',
          status: 400,
        });
      },
    },
    authenticationService: {},
    logger() {},
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())));

  const response = await fetch('http://127.0.0.1:' + server.address().port + '/v1/identities', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'person@example.test', displayName: 'Test Person' }),
  });
  assert.equal(response.status, 400);
  const body = await response.json();
  assert.equal(body.error.code, 'invalid_email');
  assert.equal(body.error.message, 'The request could not be completed.');
  assert.doesNotMatch(JSON.stringify(body), new RegExp(secretDiagnostic));
});
