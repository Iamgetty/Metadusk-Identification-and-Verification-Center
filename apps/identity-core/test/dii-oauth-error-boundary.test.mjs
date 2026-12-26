import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentityHttpServer } from '../src/http-server.mjs';

test('OAuth client errors never expose exception text in protocol descriptions', async t => {
  const secretDiagnostic = 'private-database-host-password-token';
  const server = createIdentityHttpServer({
    identityService: {},
    authenticationService: {},
    oauthServer: {
      async issueClientCredentials() {
        throw Object.assign(new Error(secretDiagnostic), { code: 'INVALID_CLIENT', status: 401 });
      },
    },
    logger() {},
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())));

  const credentials = Buffer.from('synthetic-client:synthetic-secret').toString('base64');
  const response = await fetch('http://127.0.0.1:' + server.address().port + '/oauth2/token', {
    method: 'POST',
    headers: {
      authorization: 'Basic ' + credentials,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ grant_type: 'client_credentials' }),
  });
  assert.equal(response.status, 401);
  const payload = await response.json();
  assert.equal(payload.error, 'invalid_client');
  assert.equal(payload.error_description, 'Client authentication failed.');
  assert.doesNotMatch(JSON.stringify(payload), /private-database-host-password-token/);
});
