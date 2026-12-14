import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCustomerDatabaseAuthenticationProvider, decryptTradeMateTotpSecret, verifyTradeMateTotp } from '../adapters/trademate-customer-database-auth.mjs';

function base32Encode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

test('TradeMate AES-256-GCM TOTP secret format decrypts and rejects tampering', () => {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const secret = base32Encode(Buffer.from('customer-owned-totp-secret'));
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  const encrypted = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  const payload = [iv.toString('hex'), cipher.getAuthTag().toString('hex'), encrypted.toString('hex')].join(':');
  const plaintext = decryptTradeMateTotpSecret(payload, key);
  assert.equal(plaintext.toString('utf8'), secret);
  plaintext.fill(0);
  const tampered = payload.slice(0, -2) + (payload.endsWith('00') ? '01' : '00');
  assert.throws(() => decryptTradeMateTotpSecret(tampered, key));
  key.fill(0);
});

test('TradeMate TOTP verifier matches the RFC 6238 SHA-1 six-digit test vector', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(verifyTradeMateTotp(secret, '287082', 59_000), 1);
  assert.equal(verifyTradeMateTotp(secret, '000000', 59_000), null);
});

test('TradeMate TOTP verifier rejects malformed codes and secrets', () => {
  assert.equal(verifyTradeMateTotp(base32Encode(Buffer.from('12345678901234567890')), '12345', 59_000), null);
  assert.throws(() => verifyTradeMateTotp('not-base32!', '123456', 59_000), /Invalid TOTP secret/);
});


test('TradeMate database provider enforces verify-full TLS and uses the shared customer database settings', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mdi-trademate-auth-'));
  const caPath = join(directory, 'customer-rds-ca.pem');
  const ca = '-----BEGIN CERTIFICATE-----\\nsynthetic-test-ca\\n-----END CERTIFICATE-----\\n';
  await writeFile(caPath, ca, { mode: 0o600 });
  let poolConfig;
  let poolClosed = false;
  let poolErrorHandler;
  class FakePool {
    constructor(config) { poolConfig = config; }
    on(event, handler) { assert.equal(event, 'error'); poolErrorHandler = handler; }
    async query(sql) {
      assert.equal(sql, 'SELECT 1 AS healthy');
      return { rows: [{ healthy: 1 }] };
    }
    async end() { poolClosed = true; }
  }
  try {
    const provider = await createCustomerDatabaseAuthenticationProvider({
      tenantId: 'trademate-sandbox',
      env: {
        TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://identity_login:synthetic@db.example.test:5432/trademate',
        TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
        TRADEMATE_IDENTITY_PGSSLROOTCERT: caPath,
        TRADEMATE_IDENTITY_PGSSL_SERVERNAME: 'trademate-db.example.test',
        IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
      },
      PoolClass: FakePool,
      readFileImpl: async (path, encoding) => {
        assert.equal(path, caPath);
        assert.equal(encoding, 'utf8');
        return ca;
      },
    });
    assert.equal(poolConfig.ssl.rejectUnauthorized, true);
    assert.equal(poolConfig.ssl.ca, ca);
    assert.equal(poolConfig.ssl.servername, 'trademate-db.example.test');
    assert.equal(poolConfig.options, '-c role=trademate_identity');
    assert.equal(poolConfig.max, 5);
    assert.equal(typeof poolErrorHandler, 'function');
    assert.equal(await provider.healthCheck({ tenantId: 'trademate-sandbox' }), true);
    assert.equal(await provider.healthCheck({ tenantId: 'another-tenant' }), false);
    await provider.close();
    assert.equal(poolClosed, true);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('TradeMate database provider rejects unverified TLS configuration', async () => {
  await assert.rejects(() => createCustomerDatabaseAuthenticationProvider({
    tenantId: 'trademate-sandbox',
    env: {
      TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://identity_login:synthetic@db.example.test:5432/trademate',
      TRADEMATE_IDENTITY_PGSSLMODE: 'require',
      TRADEMATE_IDENTITY_PGSSLROOTCERT: '/tmp/customer-ca.pem',
      IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
    },
    PoolClass: class {},
  }), /TLS verify-full/);
});

test('TradeMate database provider rejects an invalid injected CA reader before opening a pool', async () => {
  await assert.rejects(() => createCustomerDatabaseAuthenticationProvider({
    tenantId: 'trademate-sandbox',
    env: {
      TRADEMATE_IDENTITY_DATABASE_URL: 'postgresql://identity_login:synthetic@db.example.test:5432/trademate',
      TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
      TRADEMATE_IDENTITY_PGSSLROOTCERT: '/synthetic/customer-ca.pem',
      IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
    },
    PoolClass: class {},
    readFileImpl: null,
  }), /readFileImpl must be a function/);
});
