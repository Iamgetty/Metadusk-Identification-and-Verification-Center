import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultReadSecret, installTradeMateCustomerEnv } from '../deploy/staging/install-trademate-customer-env.mjs';

const accessAudience = 'a'.repeat(64);
const databaseUrl = 'postgresql://trademate_identity_login:' + 'p'.repeat(64) + '@dii-db-egress:5432/trademate';
const totpKey = 'b'.repeat(64);
const rateLimitHmacKey = Buffer.alloc(32, 9).toString('base64url');

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'dii-trademate-env-test-'));
  const identityEnvFile = join(root, 'identity.env');
  const customerEnvFile = join(root, 'trademate-customer.env');
  writeFileSync(identityEnvFile, [
    'IDENTITY_AWS_WORKLOAD_ISSUER=https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc',
    'IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT=https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
    'IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL=http://dii-db-egress:8443/oidc/sign',
    'IDENTITY_AWS_WORKLOAD_KMS_KEY_ID=00000000-0000-0000-0000-000000000003',
    'IDENTITY_AWS_WORKLOAD_KMS_KID=aws-email-aaaaaaaaaaaaaaaaaaaaaaaa',
    'IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON={"keys":[{"kty":"EC","crv":"P-384","x":"' + 'A'.repeat(64) + '","y":"' + 'A'.repeat(64) + '","use":"sig","alg":"ES384","kid":"aws-email-aaaaaaaaaaaaaaaaaaaaaaaa"}]}',
    'IDENTITY_AWS_WORKLOAD_ACCESS_AUD=' + accessAudience,
    '',
  ].join('\n'));
  return { root, identityEnvFile, customerEnvFile };
}

function customerSecret(overrides = {}) {
  return {
    TRADEMATE_IDENTITY_DATABASE_URL: databaseUrl,
    IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: totpKey,
    TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY: rateLimitHmacKey,
    ...overrides,
  };
}

test('TradeMate DII secret reader signs a private Secrets Manager request with STS credentials', async () => {
  let observed;
  const result = await defaultReadSecret({
    credentials: {
      AccessKeyId: 'ASIAEXAMPLE',
      SecretAccessKey: 'synthetic-secret',
      Token: 'synthetic-session-token',
    },
    clock: () => new Date('2026-12-14T16:00:00.000Z'),
    fetchImpl: async (url, options) => {
      observed = { url, options };
      return Response.json({ SecretString: '{"synthetic":"secret"}' });
    },
  });
  assert.equal(result, '{"synthetic":"secret"}');
  assert.equal(observed.url, 'https://secretsmanager.eu-north-1.amazonaws.com/');
  assert.equal(observed.options.method, 'POST');
  assert.equal(observed.options.headers.host, 'secretsmanager.eu-north-1.amazonaws.com');
  assert.equal(observed.options.headers['x-amz-target'], 'secretsmanager.GetSecretValue');
  assert.equal(observed.options.headers['x-amz-security-token'], 'synthetic-session-token');
  assert.match(observed.options.headers.authorization, /^AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE\/20261214\/eu-north-1\/secretsmanager\/aws4_request/);
  assert.equal(observed.options.body, JSON.stringify({ SecretId: 'trademate/staging/dii-identity' }));
});

test('TradeMate DII secret sync writes four required fields with root-only permissions', async () => {
  const paths = setup();
  try {
    let received;
    const ownershipRequests = [];
    const result = await installTradeMateCustomerEnv({
      ...paths,
      uid: 0,
      chown: (file, uid, gid) => ownershipRequests.push({ file, uid, gid }),
      credentialProviderFactory: ({ env }) => {
        assert.equal(env.IDENTITY_AWS_WORKLOAD_ISSUER, 'https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc');
        return async () => ({ AccessKeyId: 'ASIAEXAMPLE', SecretAccessKey: 'secret', SessionToken: 'session' });
      },
      readSecret: ({ credentials, secretId }) => {
        received = { credentials, secretId };
        return JSON.stringify(customerSecret());
      },
    });
    assert.deepEqual(result, { path: paths.customerEnvFile, fields: 4 });
    assert.equal(received.secretId, 'trademate/staging/dii-identity');
    assert.equal(received.credentials.AccessKeyId, 'ASIAEXAMPLE');
    const contents = readFileSync(paths.customerEnvFile, 'utf8');
    assert.ok(contents.includes('TRADEMATE_IDENTITY_DATABASE_URL=' + databaseUrl));
    assert.ok(contents.includes('IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY=' + totpKey));
    assert.ok(contents.includes('TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY=' + rateLimitHmacKey));
    assert.ok(contents.includes('IDENTITY_AWS_WORKLOAD_ACCESS_AUD=' + accessAudience));
    assert.equal(statSync(paths.customerEnvFile).mode & 0o777, 0o600);
    assert.equal(ownershipRequests.length, 2);
    assert.ok(ownershipRequests.every(x => x.uid === 0 && x.gid === 0));
  } finally {
    rmSync(paths.root, { recursive: true, force: true });
  }
});

test('TradeMate DII secret sync rejects unsafe DB URLs and malformed keys without writing output', async () => {
  const paths = setup();
  try {
    await assert.rejects(installTradeMateCustomerEnv({
      ...paths,
      uid: 0,
      credentialProviderFactory: () => async () => ({ AccessKeyId: 'ASIAEXAMPLE', SecretAccessKey: 'secret', SessionToken: 'session' }),
      readSecret: () => JSON.stringify(customerSecret({
        TRADEMATE_IDENTITY_DATABASE_URL: databaseUrl.replace('dii-db-egress', 'public-rds-host'),
      })),
    }), /restricted staging connection contract/);
    assert.throws(() => readFileSync(paths.customerEnvFile), /ENOENT/);
    await assert.rejects(installTradeMateCustomerEnv({
      ...paths,
      uid: 0,
      credentialProviderFactory: () => async () => ({ AccessKeyId: 'ASIAEXAMPLE', SecretAccessKey: 'secret', SessionToken: 'session' }),
      readSecret: () => JSON.stringify(customerSecret({ IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: 'bad' })),
    }), /TOTP encryption key is malformed/);
    await assert.rejects(installTradeMateCustomerEnv({
      ...paths,
      uid: 0,
      credentialProviderFactory: () => async () => ({ AccessKeyId: 'ASIAEXAMPLE', SecretAccessKey: 'secret', SessionToken: 'session' }),
      readSecret: () => JSON.stringify(customerSecret({ TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY: 'bad' })),
    }), /rate-limit HMAC key is missing or malformed/);
    assert.throws(() => readFileSync(paths.customerEnvFile), /ENOENT/);
  } finally {
    rmSync(paths.root, { recursive: true, force: true });
  }
});

test('TradeMate DII secret sync requires root execution', async () => {
  const paths = setup();
  try {
    await assert.rejects(installTradeMateCustomerEnv({ ...paths, uid: 1000 }), /as root/);
  } finally {
    rmSync(paths.root, { recursive: true, force: true });
  }
});
