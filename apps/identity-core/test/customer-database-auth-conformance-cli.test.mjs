import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../scripts/run-customer-database-auth-conformance.mjs', import.meta.url));

test('customer database authentication conformance refuses production before provider access', () => {
  const result = spawnSync(process.execPath, [script], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      NODE_ENV: 'production',
      IDENTITY_CUSTOMER_AUTH_CONFORMANCE_APPROVED: 'true',
      IDENTITY_ALLOW_CONFORMANCE_WRITES: 'true',
    },
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /restricted to staging or test/);
});

test('customer database authentication conformance requires explicit synthetic-write authorization', () => {
  const result = spawnSync(process.execPath, [script], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      NODE_ENV: 'staging',
      IDENTITY_CUSTOMER_TENANT_ID: 'dii-conformance-test',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '/tmp/customer-auth-provider.mjs',
      IDENTITY_CUSTOMER_AUTH_CONFORMANCE_EMAIL: 'identity-test@example.invalid',
      IDENTITY_CUSTOMER_AUTH_CONFORMANCE_SUBJECT: 'synthetic-user-001',
      IDENTITY_CUSTOMER_AUTH_CONFORMANCE_PASSWORD: 'synthetic-test-password-123',
    },
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Explicit authorization/);
});
