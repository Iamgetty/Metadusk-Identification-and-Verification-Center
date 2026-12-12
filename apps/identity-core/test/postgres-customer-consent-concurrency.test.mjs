import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPostgresPool } from '../src/postgres-persistence.mjs';
import {
  createPostgresCustomerMetadataStore,
  CUSTOMER_POSTGRES_METADATA_SCHEMA,
} from '../src/postgres-customer-metadata-store.mjs';

const connectionString = process.env.IDENTITY_TEST_DATABASE_URL;

test('customer PostgreSQL consent grants are atomic under concurrent grants and revocation', {
  skip: !connectionString
    ? 'Set IDENTITY_TEST_DATABASE_URL to a dedicated disposable PostgreSQL database.'
    : false,
}, async () => {
  const admin = await createPostgresPool({ connectionString });
  const role = 'dii_consent_race_' + randomBytes(4).toString('hex');
  const password = randomBytes(32).toString('hex');
  const tenantId = 'consent-race-' + randomBytes(8).toString('hex');
  let runtime = null;
  let store = null;

  try {
    await admin.query(CUSTOMER_POSTGRES_METADATA_SCHEMA);
    await admin.query(
      'CREATE ROLE ' + role + " LOGIN PASSWORD '" + password + "' NOSUPERUSER NOBYPASSRLS",
    );
    await admin.query('GRANT USAGE ON SCHEMA public TO ' + role);
    await admin.query('GRANT SELECT ON dii_customer_metadata_tenant_access TO ' + role);
    await admin.query('GRANT SELECT, INSERT, UPDATE, DELETE ON dii_customer_metadata TO ' + role);
    await admin.query(
      'INSERT INTO dii_customer_metadata_tenant_access(db_role,tenant_id) VALUES ($1,$2)',
      [role, tenantId],
    );

    const runtimeUrl = new URL(connectionString);
    runtimeUrl.username = role;
    runtimeUrl.password = password;
    runtime = await createPostgresPool({ connectionString: runtimeUrl.href });
    store = await createPostgresCustomerMetadataStore({ tenantId, pool: runtime });

    const identityId = 'synthetic-consent-owner';
    const clientId = 'synthetic-consent-client';

    const [first, second] = await Promise.all([
      store.oauthState.saveConsent(identityId, clientId, ['openid']),
      store.oauthState.saveConsent(identityId, clientId, ['profile']),
    ]);
    const persisted = await admin.query(
      "SELECT payload FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='consents' AND record_id=$2",
      [tenantId, identityId + ':' + clientId],
    );
    assert.equal(persisted.rows.length, 1, 'concurrent consent grants must persist a consent row');
    assert.deepEqual(new Set(persisted.rows[0].payload.scopes), new Set(['openid', 'profile']));
    assert.deepEqual(new Set(await store.oauthState.getConsent(identityId, clientId)),
      new Set(['openid', 'profile']));
    assert.deepEqual(new Set(first.scopes.concat(second.scopes)),
      new Set(['openid', 'profile']));

    for (let attempt = 0; attempt < 8; attempt += 1) {
      await store.oauthState.revokeConsent(identityId, clientId);
      await store.oauthState.saveConsent(identityId, clientId, ['openid']);
      const [grant, revoke] = await Promise.all([
        store.oauthState.saveConsent(identityId, clientId, ['profile']),
        store.oauthState.revokeConsent(identityId, clientId),
      ]);
      assert.equal(revoke, true);
      const finalScopes = await store.oauthState.getConsent(identityId, clientId);
      assert.ok(
        JSON.stringify(finalScopes) === '[]' || JSON.stringify(finalScopes) === '["profile"]',
        'grant and revoke must serialize into one complete outcome, never a partial lost update',
      );
      assert.ok(Array.isArray(grant.scopes));
    }

    await assert.rejects(
      store.oauthState.saveConsent(identityId, clientId, ['not-a-permission']),
      { code: 'INVALID_APPLICATION_SCOPES' },
    );
  } finally {
    if (store) await store.close().catch(() => {});
    else if (runtime) await runtime.end().catch(() => {});
    await admin.query('DELETE FROM dii_customer_metadata WHERE tenant_id=$1', [tenantId]).catch(() => {});
    await admin.query('DELETE FROM dii_customer_metadata_tenant_access WHERE db_role=$1', [role]).catch(() => {});
    await admin.query('DROP OWNED BY ' + role).catch(() => {});
    await admin.query('DROP ROLE IF EXISTS ' + role).catch(() => {});
    await admin.end();
  }
});
