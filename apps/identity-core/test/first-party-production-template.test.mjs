import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const templateUrl = new URL('../deploy/identity-first-party-production.env.example', import.meta.url);
const composeUrl = new URL('../deploy/docker-compose.first-party-production.yml', import.meta.url);

test('first-party DII workload OIDC endpoints are deployment-supplied and not TradeMate-bound', async () => {
  const [source, compose] = await Promise.all([
    readFile(templateUrl, 'utf8'),
    readFile(composeUrl, 'utf8'),
  ]);
  assert.doesNotMatch(source, /trademate\.cfd/i);
  assert.doesNotMatch(compose, /trademate\.cfd/i);
  assert.doesNotMatch(compose, /IDENTITY_AWS_WORKLOAD_ISSUER:/);
  assert.doesNotMatch(compose, /IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT:/);
  assert.match(source, /^IDENTITY_AWS_WORKLOAD_ISSUER=https:\/\/replace-with-approved-dii-oidc-host\.example\/aws-email-oidc$/m);
  assert.match(source, /^IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT=https:\/\/replace-with-approved-dii-oidc-token-host\.example\/aws-email-oidc\/token$/m);
});

test('first-party production template configures the authenticated State Authority health qualification', async () => {
  const source = await readFile(templateUrl, 'utf8');
  assert.match(source, /^IDENTITY_MAS_STATE_AUTHORITY_URL=https:\/\/replace-with-dii-state-authority-origin$/m);
  assert.match(source, /^IDENTITY_MAS_STATE_AUTHORITY_TOKEN=inject-from-secret-manager$/m);
  assert.match(source, /^IDENTITY_RATE_LIMIT_TENANT_ID=replace-with-dii-installation-tenant$/m);
});
