import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const composeUrl = new URL('../deploy/docker-compose.first-party-production.yml', import.meta.url);
const envUrl = new URL('../deploy/identity-first-party-production.env.example', import.meta.url);

test('first-party DII workload OIDC endpoints are deployment-supplied, not TradeMate-bound', async () => {
  const [compose, env] = await Promise.all([
    readFile(composeUrl, 'utf8'),
    readFile(envUrl, 'utf8'),
  ]);

  assert.equal(compose.includes('trademate.cfd'), false);
  assert.equal(env.includes('trademate.cfd'), false);
  assert.equal(compose.includes('IDENTITY_AWS_WORKLOAD_ISSUER:'), false);
  assert.equal(compose.includes('IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:'), false);
  assert.match(env, /^IDENTITY_AWS_WORKLOAD_ISSUER=https:\/\/replace-with-approved-dii-workload-oidc-host\.example\/aws-email-oidc$/m);
  assert.match(env, /^IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT=https:\/\/replace-with-approved-access-protected-host\.example\/aws-email-oidc\/token$/m);
});
