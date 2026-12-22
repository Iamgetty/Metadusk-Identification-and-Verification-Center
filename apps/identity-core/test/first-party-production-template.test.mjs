import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const templateUrl = new URL('../deploy/identity-first-party-production.env.example', import.meta.url);

test('first-party DII workload OIDC template does not inherit TradeMate hostnames', async () => {
  const source = await readFile(templateUrl, 'utf8');
  assert.doesNotMatch(source, /trademate\\.cfd/i);
  assert.match(source, /^IDENTITY_AWS_WORKLOAD_ISSUER=https:\\/\\/replace-with-approved-dii-oidc-host\\.example\\/aws-email-oidc$/m);
  assert.match(source, /^IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT=https:\\/\\/replace-with-approved-dii-oidc-token-host\\.example\\/aws-email-oidc\\/token$/m);
});
