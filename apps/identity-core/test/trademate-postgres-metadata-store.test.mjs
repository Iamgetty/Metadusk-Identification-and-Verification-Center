import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCustomerMetadataStore } from '../src/trademate-postgres-metadata-store.mjs';

test('TradeMate metadata provider requires certificate-verified PostgreSQL TLS', async () => {
  await assert.rejects(
    createCustomerMetadataStore({ tenantId: 'tenant-a', env: { TRADEMATE_IDENTITY_DATABASE_URL: 'postgres://private/db', TRADEMATE_IDENTITY_PGSSLMODE: 'require' } }),
    /TLS verify-full/,
  );
});

test('metadata and OAuth state operations are tenant-scoped and use hashed protocol keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mdi-metadata-'));
  const caPath = join(directory, 'ca.pem');
  await writeFile(caPath, '-----BEGIN CERTIFICATE-----\\nTEST\\n-----END CERTIFICATE-----\\n');
  class FakePool {
    static instance;
    static healthAvailable = true;
    constructor(options) { this.options = options; this.calls = []; FakePool.instance = this; }
    async query(sql, values = []) {
      if (values.length > 0 && !/\$\d+/.test(sql)) throw new Error('bind message supplies parameters but query has no placeholders');
      this.calls.push({ sql, values });
      if (sql.includes('consume') || sql.includes('DELETE FROM trademate_private.customer_identity_oauth_pending')) {
        return { rowCount: 1, rows: [{ payload: { identityId: 'mdi_ext_subject', clientId: 'mdi_app_test' } }] };
      }
      if (sql.includes('customer_identity_tenant_access')) return { rowCount: 1, rows: [{ available: FakePool.healthAvailable }] };
      if (sql.includes('RETURNING payload')) return { rowCount: 1, rows: [{ payload: { identityId: 'mdi_ext_subject' } }] };
      return { rowCount: 1, rows: [] };
    }
    async connect() {
      return {
        query: async (sql, values = []) => {
          if (values.length > 0 && !/\$\d+/.test(sql)) throw new Error('bind message supplies parameters but query has no placeholders');
          this.calls.push({ sql, values });
          return { rowCount: 1, rows: [] };
        },
        release() {},
      };
    }
    async end() {}
  }
  try {
    const store = await createCustomerMetadataStore({
      tenantId: 'trademate-sandbox',
      env: {
        TRADEMATE_IDENTITY_DATABASE_URL: 'postgres://identity@private-rds/trademate',
        TRADEMATE_IDENTITY_PGSSLMODE: 'verify-full',
        TRADEMATE_IDENTITY_PGSSLROOTCERT: caPath,
        TRADEMATE_IDENTITY_PGSSL_SERVERNAME: 'trademate-db.example.test',
      },
      PoolClass: FakePool,
    });
    assert.equal(FakePool.instance.options.ssl.servername, 'trademate-db.example.test');
    const created = await store.applications.create({
      ownerIdentityId: 'mdi_ext_subject', name: 'Sandbox client', type: 'confidential',
      redirectUris: ['https://client.example.test/callback'], scopes: ['openid'],
    });
    assert.match(created.application.clientId, /^mdi_app_[a-f0-9]{32}$/);
    assert.equal(created.clientSecret.length > 30, true);
    const insert = FakePool.instance.calls.find(call => call.sql.includes("record_type,record_id,owner_id,lookup_value,status,payload,secret_hash"));
    assert.ok(insert);
    assert.equal(insert.values[0], 'trademate-sandbox');
    let assumedRole = false;
    await FakePool.instance.options.onConnect({ query: async sql => { assumedRole = sql === 'SET ROLE trademate_identity'; } });
    assert.equal(assumedRole, true, 'the connection must assume the dedicated customer database role');
    assert.equal(JSON.stringify(insert.values).includes(created.clientSecret), false, 'plaintext client secret must not be persisted');
    assert.match(insert.values.at(-1), /^[0-9a-f]{64}$/);

    await assert.rejects(store.oauthState.createPending(Buffer.alloc(16, 1), { identityId: 'x' }, 1), /exactly 32 bytes/);
    const stateHash = Buffer.alloc(32, 7);
    await store.oauthState.createPending(stateHash, {
      identityId: 'mdi_ext_subject', clientId: 'mdi_app_test', state: 'synthetic-state-value',
      nonce: 'synthetic-nonce-value', redirectUri: 'https://client.example.test/callback',
      codeChallenge: 'A'.repeat(43), codeChallengeMethod: 'S256',
    }, Math.floor(Date.now() / 1000) + 60);
    const pendingInsert = FakePool.instance.calls.find(call => call.sql.includes('INSERT INTO trademate_private.customer_identity_oauth_pending'));
    assert.equal(pendingInsert.values[0], 'trademate-sandbox');
    assert.equal(pendingInsert.values[1], stateHash.toString('hex'));
    const codeHash = Buffer.alloc(32, 8);
    await store.oauthState.createAuthorizationCode(codeHash, {
      identityId: 'mdi_ext_subject', clientId: 'mdi_app_test',
      redirectUri: 'https://client.example.test/callback',
      codeChallenge: 'A'.repeat(43), codeChallengeMethod: 'S256',
      expiresAt: Math.floor(Date.now() / 1000) + 60,
    });
    const cleanupCalls = FakePool.instance.calls.filter(call =>
      call.sql.includes('DELETE FROM trademate_private.customer_identity_oauth_') &&
      call.sql.includes('LIMIT 100'),
    );
    assert.ok(cleanupCalls.length >= 5, 'pending and authorization-code creation must perform bounded expiry cleanup');
    for (const table of ['pending', 'codes', 'revoked', 'issued']) {
      assert.ok(cleanupCalls.some(call => call.sql.includes('customer_identity_oauth_' + table)),
        'expiry cleanup must cover ' + table);
    }
    assert.ok(cleanupCalls.filter(call => call.sql.includes('customer_identity_oauth_codes')).length >= 2,
      'pending and authorization-code creation must both clean expired codes');

    await store.oauthState.revokeConsent('mdi_ext_subject', 'mdi_app_test');
    const revokeIssued = FakePool.instance.calls.find(call => call.sql.includes('INSERT INTO trademate_private.customer_identity_oauth_revoked') && call.sql.includes('SELECT tenant_id,jti'));
    assert.deepEqual(revokeIssued.values, ['trademate-sandbox', 'mdi_ext_subject', 'mdi_app_test', revokeIssued.values[3]]);
    assert.equal(typeof revokeIssued.values[3], 'number', 'consent revocation must bind the expiry cutoff after the tenant and identity keys');
    assert.ok(cleanupCalls.every(call => call.values[0] === 'trademate-sandbox'), 'expiry cleanup must remain tenant-scoped');
    assert.equal(await store.healthCheck(), true);
    const readinessQuery = FakePool.instance.calls.find(call => call.sql.includes('customer_identity_tenant_access'));
    assert.match(readinessQuery.sql, /\$1::text IS NOT NULL/);
    assert.deepEqual(readinessQuery.values, ['trademate-sandbox']);
    assert.match(readinessQuery.sql, /relrowsecurity/);
    assert.match(readinessQuery.sql, /customer_identity_tenant_isolation/);
    assert.match(readinessQuery.sql, /checksum ~ '\^\[0-9a-f\]\{64\}\
    for (const table of [
      'customer_identity_metadata',
      'customer_identity_oauth_consents',
      'customer_identity_oauth_pending',
      'customer_identity_oauth_codes',
      'customer_identity_oauth_revoked',
      'customer_identity_oauth_issued',
    ]) {
      assert.ok(readinessQuery.sql.includes(table), 'readiness must verify ' + table);
    }
    await store.close();
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
/);
    FakePool.healthAvailable = false;
    assert.equal(await store.healthCheck(), false, 'missing restricted-role/RLS/schema qualification must fail readiness');
    FakePool.healthAvailable = true;
    for (const table of [
      'customer_identity_metadata',
      'customer_identity_oauth_consents',
      'customer_identity_oauth_pending',
      'customer_identity_oauth_codes',
      'customer_identity_oauth_revoked',
      'customer_identity_oauth_issued',
    ]) {
      assert.ok(readinessQuery.sql.includes(table), 'readiness must verify ' + table);
    }
    await store.close();
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
