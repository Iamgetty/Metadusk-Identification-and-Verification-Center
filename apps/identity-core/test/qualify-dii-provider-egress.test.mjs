import test from 'node:test';
import assert from 'node:assert/strict';
import { qualifyDiiProviderEgress } from '../scripts/qualify-dii-provider-egress.mjs';

const env = {
  NODE_ENV: 'test',
  IDENTITY_OIDC_ISSUER: 'https://login.customer.test/tenant-a',
  IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test',
  IDENTITY_SIGNER_URL: 'https://signer.metadusk.test',
  IDENTITY_RATE_LIMIT_REDIS_URL: 'rediss://rate-limit.customer.test:6380',
};

const addresses = {
  'login.customer.test': '2001:4860:4860::1',
  'auth.customer.test': '2001:4860:4860::2',
  'tokens.customer.test': '2001:4860:4860::3',
  'keys.customer.test': '2001:4860:4860::4',
  'metadata.customer.test': '2001:4860:4860::5',
  'signer.metadusk.test': '2001:4860:4860::6',
  'rate-limit.customer.test': '2001:4860:4860::7',
  'trademate-db.customer.test': '2001:4860:4860::8',
};

const resolver = async hostname => {
  const address = addresses[hostname];
  if (!address) throw new Error('No synthetic AAAA record.');
  return [{ address, family: 6 }];
};

const discovery = {
  issuer: 'https://login.customer.test/tenant-a',
  authorization_endpoint: 'https://auth.customer.test/authorize',
  token_endpoint: 'https://tokens.customer.test/token',
  jwks_uri: 'https://keys.customer.test/jwks',
  userinfo_endpoint: 'https://tokens.customer.test/userinfo',
};

test('provider egress qualification discovers all OIDC endpoints and proposes IPv6-only rules', async () => {
  const calls = [];
  const report = await qualifyDiiProviderEgress({
    env,
    resolver,
    discoveryFetcher: async (url, pinnedAddress) => {
      calls.push({ url: String(url), pinnedAddress });
      return discovery;
    },
  });

  assert.equal(report.status, 'qualified-for-egress-review');
  assert.equal(report.addressFamily, 'IPv6-only');
  assert.equal(report.networkMutationPerformed, false);
  assert.equal(report.discoveryIssuerMatched, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://login.customer.test/tenant-a/.well-known/openid-configuration');
  assert.equal(calls[0].pinnedAddress, addresses['login.customer.test']);
  assert.ok(report.endpoints.some(item => item.name === 'oidc_authorization_endpoint'));
  assert.ok(report.endpoints.some(item => item.name === 'oidc_jwks_uri'));
  assert.ok(report.endpoints.some(item => item.name === 'distributed_rate_limiter' && item.port === 6380));
  assert.ok(report.proposedSecurityGroupEgress.every(rule =>
    rule.protocol === 'tcp' && rule.address.endsWith('/128') && rule.port > 0));
  assert.ok(report.proposedSecurityGroupEgress.some(rule =>
    rule.address === addresses['tokens.customer.test'] + '/128' &&
    rule.purposes.includes('oidc_token_endpoint') &&
    rule.purposes.includes('oidc_userinfo_endpoint')));
});

test('provider egress qualification handles the TradeMate PostgreSQL adapter without OIDC or Redis', async () => {
  const report = await qualifyDiiProviderEgress({
    env: {
      NODE_ENV: 'test',
      IDENTITY_SIGNER_URL: 'https://signer.metadusk.test',
      TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://synthetic:never-log-this@trademate-db.customer.test:5432/trademate',
      TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
      TRADEMATE_IDENTITY_PGSSLROOTCERT: '/run/secrets/trademate-ca.pem',
    },
    resolver,
    discoveryFetcher: async () => { throw new Error('OIDC discovery must not run in TradeMate database mode.'); },
  });
  assert.equal(report.endpoints.length, 2);
  assert.ok(report.endpoints.some(item => item.name === 'trademate_customer_postgres' && item.port === 5432));
  assert.ok(report.endpoints.some(item => item.name === 'remote_signer' && item.port === 443));
  assert.ok(report.proposedSecurityGroupEgress.some(rule =>
    rule.address === addresses['trademate-db.customer.test'] + '/128' &&
    rule.port === 5432 &&
    rule.purposes.includes('trademate_customer_postgres_auth_metadata_rate_limit')));
  assert.doesNotMatch(JSON.stringify(report), /never-log-this/);
});

test('TradeMate PostgreSQL egress qualification rejects TLS modes other than verify-full', async () => {
  await assert.rejects(
    qualifyDiiProviderEgress({
      env: {
        NODE_ENV: 'test',
        IDENTITY_SIGNER_URL: 'https://signer.metadusk.test',
        TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://synthetic@trademate-db.customer.test:5432/trademate',
        TRADEMATE_IDENTITY_PGSSLMODE: 'require',
        TRADEMATE_IDENTITY_PGSSLROOTCERT: '/run/secrets/trademate-ca.pem',
      },
      resolver,
    }),
    /TLS verify-full/,
  );
});

test('provider egress qualification rejects missing IPv6 rather than falling back to IPv4', async () => {
  await assert.rejects(
    qualifyDiiProviderEgress({
      env,
      resolver: async () => [{ address: '192.0.2.10', family: 4 }],
      discoveryFetcher: async () => discovery,
    }),
    /no usable public IPv6 address; IPv4 fallback is disabled/,
  );
});

test('provider egress qualification rejects private and special-use IPv6 addresses', async () => {
  for (const address of ['::1', '::192.0.2.1', '1000::1', 'fc00::1', 'fe80::1', 'ff02::1', '2001:db8::1']) {
    await assert.rejects(
      qualifyDiiProviderEgress({
        env,
        resolver: async () => [{ address, family: 6 }],
        discoveryFetcher: async () => discovery,
      }),
      /no usable public IPv6 address/,
    );
  }
});

test('provider egress qualification rejects issuer substitution and production execution', async () => {
  await assert.rejects(
    qualifyDiiProviderEgress({
      env,
      resolver,
      discoveryFetcher: async () => ({ ...discovery, issuer: 'https://attacker.customer.test' }),
    }),
    /does not exactly match/,
  );
  await assert.rejects(
    qualifyDiiProviderEgress({
      env: { ...env, NODE_ENV: 'production' },
      resolver,
      discoveryFetcher: async () => discovery,
    }),
    /restricted to explicit staging or test mode/,
  );
});

test('provider egress qualification preserves an OIDC issuer without a trailing slash', async () => {
  const rootIssuerEnv = { ...env, IDENTITY_OIDC_ISSUER: 'https://login.customer.test' };
  const report = await qualifyDiiProviderEgress({
    env: rootIssuerEnv,
    resolver,
    discoveryFetcher: async url => {
      assert.equal(String(url), 'https://login.customer.test/.well-known/openid-configuration');
      return { ...discovery, issuer: 'https://login.customer.test' };
    },
  });
  assert.equal(report.discoveryIssuerMatched, true);
});

test('provider egress qualification preserves explicit HTTPS ports', async () => {
  const report = await qualifyDiiProviderEgress({
    env: {
      ...env,
      IDENTITY_CUSTOMER_METADATA_API_URL: 'https://metadata.customer.test:8443',
      IDENTITY_SIGNER_URL: 'https://signer.metadusk.test:9443',
    },
    resolver,
    discoveryFetcher: async () => discovery,
  });
  assert.ok(report.proposedSecurityGroupEgress.some(rule =>
    rule.address === addresses['metadata.customer.test'] + '/128' && rule.port === 8443));
  assert.ok(report.proposedSecurityGroupEgress.some(rule =>
    rule.address === addresses['signer.metadusk.test'] + '/128' && rule.port === 9443));
});
