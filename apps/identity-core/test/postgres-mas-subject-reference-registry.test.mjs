import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresMasSubjectReferenceRegistry } from '../src/postgres-mas-subject-reference-registry.mjs';

const authorityId = 'mas-production-authority';
const request = { tenantId: 'tenant-a', subjectRef: 'mas-subject-opaque' };
const personRow = {
  tenant_id: 'tenant-a', mas_authority_id: authorityId, mas_subject_ref: request.subjectRef,
  identity_id: 'mdi_identity_a', service_identity_id: null, link_status: 'active',
  identity_status: 'active', service_status: null, organisation_status: null,
};

function poolFor({ resolvedRow = personRow, identityExists = true } = {}) {
  const calls = [];
  const pool = {
    calls,
    async query(sql, values = []) {
      calls.push({ scope: 'pool', sql, values });
      if (sql.startsWith('SELECT 1 FROM mas_subject_identity_links')) return { rows: [] };
      if (sql.includes('FROM mas_subject_identity_links l')) return { rows: resolvedRow ? [resolvedRow] : [] };
      throw new Error('Unexpected pool query: ' + sql);
    },
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ scope: 'client', sql, values });
          if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] };
          if (sql.includes('FROM identities WHERE id=$1')) return { rows: identityExists ? [{ id: values[0] }] : [] };
          if (sql.includes('INSERT INTO mas_subject_identity_links')) return { rows: [{
            id: values[0], tenant_id: values[1], mas_authority_id: values[2],
            mas_subject_ref: values[3], identity_id: values[4], service_identity_id: values[5],
            linked_by_identity_id: values[6], evidence_ref: values[7], status: 'active',
            created_at: new Date('2026-12-20T12:00:00.000Z'),
            updated_at: new Date('2026-12-20T12:00:00.000Z'), revoked_at: null,
          }] };
          if (sql.includes('INSERT INTO identity_audit_events')) return { rows: [], rowCount: 1 };
          throw new Error('Unexpected client query: ' + sql);
        },
        release() { calls.push({ scope: 'client', sql: 'RELEASE', values: [] }); },
      };
    },
  };
  return pool;
}

test('requires an explicit trusted MAS authority identifier', () => {
  const pool = poolFor();
  assert.throws(() => new PostgresMasSubjectReferenceRegistry(pool), /authorityId is required/);
  assert.throws(() => new PostgresMasSubjectReferenceRegistry(pool, { authorityId: ' ' }), /authorityId is required/);
});

test('resolves an active person only within tenant and configured MAS authority', async () => {
  const pool = poolFor();
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId });
  const result = await registry.resolve(request);
  assert.equal(result.status, 'active');
  assert.equal(result.identityId, 'mdi_identity_a');
  const query = pool.calls.find(call => call.sql.includes('FROM mas_subject_identity_links l'));
  assert.match(query.sql, /l\.tenant_id=\$1 AND l\.mas_authority_id=\$2 AND l\.mas_subject_ref=\$3/);
  assert.deepEqual(query.values, ['tenant-a', authorityId, request.subjectRef]);
});

test('returns null for an unknown subject and inactive for a revoked or disabled identity', async () => {
  const missing = new PostgresMasSubjectReferenceRegistry(poolFor({ resolvedRow: null }), { authorityId });
  assert.equal(await missing.resolve(request), null);
  const revokedRow = { ...personRow, link_status: 'revoked' };
  const revoked = new PostgresMasSubjectReferenceRegistry(poolFor({ resolvedRow: revokedRow }), { authorityId });
  assert.equal((await revoked.resolve(request)).status, 'inactive');
  const disabledRow = { ...personRow, identity_status: 'suspended' };
  const disabled = new PostgresMasSubjectReferenceRegistry(poolFor({ resolvedRow: disabledRow }), { authorityId });
  assert.equal((await disabled.resolve(request)).status, 'inactive');
});

test('links an explicitly selected active DII identity and writes an audit event atomically', async () => {
  const pool = poolFor();
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId, authorizeLink: async input => ({
    authorized: true, ...input, principalTenantBindingVerified: true,
    actorTenantMembershipVerified: true, actorPermissionVerified: true, evidenceVerified: true,
  }) });
  const result = await registry.link({
    ...request, identityId: 'mdi_identity_a', linkedByIdentityId: 'mdi_admin_a',
    evidenceRef: 'verified-link-case-001',
  });
  assert.equal(result.tenantId, 'tenant-a');
  assert.equal(result.authorityId, authorityId);
  assert.equal(result.identityId, 'mdi_identity_a');
  assert.equal(pool.calls.some(call => call.sql === 'BEGIN'), true);
  assert.equal(pool.calls.some(call => call.sql.includes('INSERT INTO identity_audit_events')), true);
  assert.equal(pool.calls.at(-2).sql, 'COMMIT');
});

test('rejects implicit/email-only linking and inactive DII principals', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor({ identityExists: false }), { authorityId, authorizeLink: async input => ({ authorized: true, ...input, principalTenantBindingVerified: true, actorTenantMembershipVerified: true, actorPermissionVerified: true, evidenceVerified: true }) });
  await assert.rejects(() => registry.link({ ...request, email: 'person@example.com' }), /Exactly one DII identityId/);
  await assert.rejects(() => registry.link({ ...request, identityId: 'mdi_identity_a' }), /authenticated DII linking actor/);
  await assert.rejects(() => registry.link({ ...request, identityId: 'mdi_identity_missing', linkedByIdentityId: 'mdi_admin_a', evidenceRef: 'case-001' }), { code: 'DII_IDENTITY_NOT_ACTIVE' });
});

test('health check reports schema availability without falling back to memory', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId });
  assert.equal(await registry.healthCheck(), true);
});


test('fails closed when trusted tenant-scoped subject-link authorization is not configured', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId });
  await assert.rejects(() => registry.link({
    ...request, identityId: 'mdi_identity_a', linkedByIdentityId: 'mdi_admin_a',
    evidenceRef: 'verified-link-case-001',
  }), { code: 'DII_MAS_LINK_AUTHORIZER_REQUIRED' });
});

test('rejects tenant, actor, permission, or evidence claims not verified by trusted provisioning port', async () => {
  const invalidResults = [
    { authorized: true, tenantId: 'tenant-b' },
    { authorized: true, actorPermissionVerified: false },
    { authorized: true, evidenceVerified: false },
    { authorized: true, principalTenantBindingVerified: false },
    { authorized: true, actorTenantMembershipVerified: false },
  ];
  for (const partial of invalidResults) {
    const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), {
      authorityId,
      authorizeLink: async input => ({
        authorized: true, ...input, principalTenantBindingVerified: true,
        actorTenantMembershipVerified: true, actorPermissionVerified: true, evidenceVerified: true,
        ...partial,
      }),
    });
    await assert.rejects(() => registry.link({
      ...request, identityId: 'mdi_identity_a', linkedByIdentityId: 'mdi_admin_a',
      evidenceRef: 'verified-link-case-001',
    }), { code: 'DII_MAS_LINK_AUTHORIZATION_REJECTED' });
  }
});


test('revocation fails closed without trusted tenant-scoped authorization', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId });
  await assert.rejects(() => registry.revoke({
    tenantId: 'tenant-a', subjectRef: 'mas-subject-opaque',
    actorIdentityId: 'mdi_admin_a', reasonCode: 'security.review',
  }), { code: 'DII_MAS_REVOKE_AUTHORIZER_REQUIRED' });
});
