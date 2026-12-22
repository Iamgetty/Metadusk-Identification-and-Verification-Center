import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthenticationService } from '../src/authentication-service.mjs';

test('MAS-owned identity without a DII password verifier cannot create a DII session', async () => {
  let sessionCreations = 0;
  const record = {
    id: 'mdi_mas_owned_test',
    email: 'mas-owned@example.test',
    displayName: 'MAS-owned identity',
    passwordHash: null,
    status: 'active',
  };
  const authentication = new AuthenticationService({
    identityRepository: {
      async findByEmail(email) {
        return email === record.email ? record : null;
      },
    },
    identityService: {
      async getById(id) {
        return id === record.id ? {
          id: record.id, email: record.email, displayName: record.displayName, status: record.status,
        } : null;
      },
    },
    sessions: {
      async create() {
        sessionCreations += 1;
        return { token: 'must-not-be-issued' };
      },
    },
  });

  await assert.rejects(
    authentication.login({ email: record.email, password: 'correct horse battery' }),
    { code: 'INVALID_CREDENTIALS' },
  );
  assert.equal(sessionCreations, 0, 'DII must not issue a password session for a MAS-owned principal');
});
