import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

test('selecting MIS fails closed instead of falling back to memory', async () => {
  const child = spawn(process.execPath, ['src/index.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      IDENTITY_AUTHORITY: 'customer',
      IDENTITY_PERSISTENCE: 'memory',
      IDENTITY_PERSISTENCE_PROVIDER: 'metadusk-mis',
      IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK: 'false',
      IDENTITY_CUSTOMER_PROVIDER_MODULE: '',
      IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE: '',
      IDENTITY_CUSTOMER_METADATA_STORE_MODULE: '',
      IDENTITY_SIGNING_KEY_PROVIDER_MODULE: '',
      IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE: '',
      DATABASE_URL: '',
      IDENTITY_DATABASE_URL: '',
      IDENTITY_CUSTOMER_DATABASE_URL: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });
  const [code] = await once(child, 'exit');
  assert.notEqual(code, 0, 'unqualified MIS selection must not start');
  assert.match(stderr, /MIS_PERSISTENCE_NOT_AVAILABLE/);
});
