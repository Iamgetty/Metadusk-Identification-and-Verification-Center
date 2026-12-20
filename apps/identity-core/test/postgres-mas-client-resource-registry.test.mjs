import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresMasClientResourceRegistry } from '../src/postgres-mas-client-resource-registry.mjs';

const authorityId = 'mas-production-authority';
const tuple = {
  tenantId: 'tenant-a', clientId: 'mdi_app_a',
  audience: 'https://api.example.test', resource: 'https://api.example.test/contracts',
};
const bindingRow = {
  id: 'mdi_masbinding_a', tenant_id: tuple.tenantId, mas_authority_id: authorityId,
  client_id: tuple.clientId, organisation_id: 'mdi_org_a',
  audience: tuple.audience, resource: tuple.resource, status: 'active',
  bound_by_identity_id: 'mdi_admin_a',
  created_at: new Date('2026-12-20T12:00:00.000Z'),
  updated_at: new Date('2026-12-20T12:00:00.000Z'), revoked_at: null,
};

function poolFor({ resolvedRow = {
  ...bindingRow, binding_status: 'active', client_status: 'active',
  owner_status: 'active', owner_membership_status: 'active', organisation_status: 'active',
}, conflict = false } = {}) {
  const calls = [];
  const pool = {
    calls,
    async query(sql, values = []) {
      calls.push({ scope: 'pool', sql, values });
      if (sql.startsWith('SELECT 1 FROM mas_tenant_client_resource_bindings')) return { rows: [] };
      if (sql.includes('FROM mas_tenant_client_resource_bindings b')) return { rows: resolvedRow ? [resolvedRow] : [] };
      throw new Error('Unexpected pool query: ' + sql);
    },
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ scope: 'client', sql, values });
          if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(sql)) return { rows: [] };
          if (sql.includes('FROM applications a')) return { rows: [{ client_id: tuple.clientId, owner_identity_id: 'mdi_owner_a' }] };
          if (sql.includes('FROM organisation_memberships')) return { rows: [
            { identity_id: 'mdi_admin_a', role: 'admin' }, { identity_id: 'mdi_owner_a', role: 'developer' },
          ] };
          if (sql.includes('FROM organisations WHERE')) return { rows: [{ id: 'mdi_org_a' }] };
          if (sql.includes('INSERT INTO mas_tenant_client_resource_bindings')) return { rows: conflict ? [] : [{
            ...bindingRow, id: values[0], tenant_id: values[1], mas_authority_id: values[2],
            client_id: values[3], organisation_id: values[4], audience: values[5], resource: values[6],
            bound_by_identity_id: values[7],
          }] };
          if (sql.includes('SELECT * FROM mas_tenant_client_resource_bindings')) return { rows: [bindingRow] };
          if (sql.includes('INSERT INTO identity_audit_events')) return { rows: [] };
          if (sql.includes('SELECT m.role FROM organisation_memberships')) return { rows: [{ role: 'admin' }] };
          if (sql.includes('UPDATE mas_tenant_client_resource_bindings')) return { rows: [{ id: bindingRow.id, organisation_id: bindingRow.organisation_id }] };
          throw new Error('Unexpected client query: ' + sql);
        },
        release() { calls.push({ scope: 'client', sql: 'RELEASE', values: [] }); },
      };
    },
  };
  return pool;
}

test('requires explicit MAS authority and canonical HTTPS audience/resource tuple', async () => {
  const pool = poolFor();
  assert.throws(() => new PostgresMasClientResourceRegistry(pool), /authorityId is required/);
  const registry = new PostgresMasClientResourceRegistry(pool, { authorityId });
  await assert.rejects(registry.resolve({ ...tuple, audience: 'http://api.example.test' }), /absolute HTTPS URL/);
  await assert.rejects(registry.resolve({ ...tuple, resource: 'https://user:pass@api.example.test/path' }), /without credentials or fragments/);
});

test('resolves exact tenant, authority, client, audience and resource to an active organisation', async () => {
  const pool = poolFor();
  const registry = new PostgresMasClientResourceRegistry(pool, { authorityId });
  const result = await registry.resolve(tuple);
  assert.equal(result.status, 'active');
  assert.equal(result.organisationId, 'mdi_org_a');
  const query = pool.calls.find(call => call.sql.includes('FROM mas_tenant_client_resource_bindings b'));
  assert.match(query.sql, /b\.tenant_id=\$1 AND b\.mas_authority_id=\$2 AND b\.client_id=\$3/);
  assert.deepEqual(query.values, [tuple.tenantId, authorityId, tuple.clientId, tuple.audience, tuple.resource]);
});

test('fails closed for missing or inactive binding, client, owner, membership or organisation', async () => {
  const missing = new PostgresMasClientResourceRegistry(poolFor({ resolvedRow: null }), { authorityId });
  assert.equal(await missing.resolve(tuple), null);
  for (const field of ['binding_status', 'client_status', 'owner_status', 'owner_membership_status', 'organisation_status']) {
    const registry = new PostgresMasClientResourceRegistry(poolFor({
      resolvedRow: { ...bindingRow, binding_status: 'active', client_status: 'active',
        owner_status: 'active', owner_membership_status: 'active', organisation_status: 'active', [field]: 'revoked' },
    }), { authorityId });
    assert.equal((await registry.resolve(tuple)).status, 'inactive', field);
  }
});

test('binds only when an active organisation admin and active application owner membership are present', async () => {
  const pool = poolFor();
  const registry = new PostgresMasClientResourceRegistry(pool, { authorityId });
  const result = await registry.bind({
    ...tuple, organisationId: 'mdi_org_a', actorIdentityId: 'mdi_admin_a',
  });
  assert.equal(result.tenantId, tuple.tenantId);
  assert.equal(result.organisationId, 'mdi_org_a');
  const adminQuery = pool.calls.find(call => call.sql.includes('FROM organisation_memberships'));
  assert.match(adminQuery.sql, /JOIN identities i ON i.id=m.identity_id AND i.status='active'/);
  assert.equal(pool.calls.some(call => call.sql.includes('INSERT INTO identity_audit_events')), true);
  assert.equal(pool.calls.at(-2).sql, 'COMMIT');
});

test('records an audit event when an organisation admin revokes a binding', async () => {
  const pool = poolFor();
  const registry = new PostgresMasClientResourceRegistry(pool, { authorityId });
  assert.equal(await registry.revoke({
    ...tuple, actorIdentityId: 'mdi_admin_a', reasonCode: 'customer_offboarded',
  }), true);
  assert.equal(pool.calls.some(call => call.sql.includes('mas.client_resource.revoked')), true);
});

test('health check requires the durable PostgreSQL binding table', async () => {
  const registry = new PostgresMasClientResourceRegistry(poolFor(), { authorityId });
  assert.equal(await registry.healthCheck(), true);
});
