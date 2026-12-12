import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPostgresPool } from '../src/postgres-persistence.mjs';
import {
  createPostgresCustomerMetadataStore,
  CUSTOMER_POSTGRES_METADATA_SCHEMA,
} from '../src/postgres-customer-metadata-store.mjs';

const connectionString = process.env.IDENTITY_TEST_DATABASE_URL;

test('customer PostgreSQL organisation membership mutations serialize and preserve ownership', {
  skip: !connectionString
    ? 'Set IDENTITY_TEST_DATABASE_URL to a dedicated disposable PostgreSQL database.'
    : false,
}, async () => {
  const admin = await createPostgresPool({ connectionString });
  const role = 'dii_org_members_' + randomBytes(4).toString('hex');
  const password = randomBytes(32).toString('hex');
  const tenantId = 'org-members-' + randomBytes(8).toString('hex');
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

    const ownerIdentityId = 'synthetic-org-owner';
    const org = await store.organisations.create({ name: 'Concurrency Test Org', ownerIdentityId });
    const ownerMembership = await store.organisations.membership(org.id, ownerIdentityId);
    assert.equal(ownerMembership.role, 'owner');

    const duplicateAdds = await Promise.allSettled([
      store.organisations.addMember(org.id, 'synthetic-member', 'member'),
      store.organisations.addMember(org.id, 'synthetic-member', 'admin'),
    ]);
    assert.equal(duplicateAdds.filter(result => result.status === 'fulfilled').length, 1);
    const rejectedAdd = duplicateAdds.find(result => result.status === 'rejected');
    assert.equal(rejectedAdd.reason.code, 'MEMBERSHIP_EXISTS');

    const changed = await store.organisations.updateRole(org.id, 'synthetic-member', 'admin');
    assert.equal(changed.role, 'admin');
    const ownerLink = await admin.query(
      "SELECT owner_id FROM dii_customer_metadata WHERE tenant_id=$1 AND namespace='memberships' AND record_id=$2",
      [tenantId, org.id + ':synthetic-member'],
    );
    assert.equal(ownerLink.rows[0].owner_id, ownerIdentityId,
      'role updates must preserve the organisation owner as the membership owner_id');

    const race = await Promise.all([
      store.organisations.updateRole(org.id, 'synthetic-member', 'member'),
      store.organisations.removeMember(org.id, 'synthetic-member'),
    ]);
    assert.ok(race[0] === null || race[0].role === 'member');
    assert.equal(race[1], true);
    assert.equal(await store.organisations.membership(org.id, 'synthetic-member'), null,
      'a concurrent role update must not resurrect a removed membership');

    await assert.rejects(
      store.organisations.removeMember(org.id, ownerIdentityId),
      { code: 'OWNER_ROLE_PROTECTED' },
    );
    assert.equal((await store.organisations.members(org.id)).some(member => member.role === 'owner'), true);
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
