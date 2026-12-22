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
          if (sql.includes('FROM mas_tenant_organisation_bindings')) return { rows: [{ tenant_id: values[0] }] };
          if (sql.includes('FROM organisations WHERE')) return { rows: [{ id: values[0] }] };
          if (sql.includes('FROM identities i') && sql.includes('organisation_memberships m')) {
            if (values[0] === 'mdi_admin_a') return { rows: [{ id: values[0], role: 'admin' }] };
            return { rows: identityExists ? [{ id: values[0], role: 'member' }] : [] };
          }
          if (sql.includes('FROM service_identities s')) return { rows: identityExists ? [{ id: values[0] }] : [] };
          if (sql.includes('UPDATE mas_subject_identity_links')) return { rows: [] };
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
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId,
    authorizeLink: async input => ({ authorized: true, ...input, organisationId: 'mdi_org_a',
      principalTenantBindingVerified: true, actorTenantMembershipVerified: true,
      actorPermissionVerified: true, evidenceVerified: true }),
  });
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
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor({ identityExists: false }), { authorityId,
    authorizeLink: async input => ({ authorized: true, ...input, organisationId: 'mdi_org_a',
      principalTenantBindingVerified: true, actorTenantMembershipVerified: true,
      actorPermissionVerified: true, evidenceVerified: true }),
  });
  await assert.rejects(() => registry.link({ ...request, email: 'person@example.com' }), /Exactly one DII identityId/);
  await assert.rejects(() => registry.link({ ...request, identityId: 'mdi_identity_a' }), /authenticated DII linking actor/);
  await assert.rejects(() => registry.link({ ...request, identityId: 'mdi_identity_missing', linkedByIdentityId: 'mdi_admin_a', evidenceRef: 'case-001' }), { code: 'DII_IDENTITY_NOT_ACTIVE_IN_TENANT' });
});

test('health check reports schema availability without falling back to memory', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId, ...trustedTenantEvidence });
  assert.equal(await registry.healthCheck(), true);
  const untrusted = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId });
  assert.equal(await untrusted.healthCheck(), false);
});

 
test('fails closed without trusted link and revoke authorizers', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(poolFor(), { authorityId });
  await assert.rejects(() => registry.link({
    ...request, identityId:'mdi_identity_a',linkedByIdentityId:'mdi_admin_a',evidenceRef:'case-001',
  }), { code:'DII_MAS_LINK_AUTHORIZER_REQUIRED' });
  await assert.rejects(() => registry.revoke({
    ...request,actorIdentityId:'mdi_admin_a',reasonCode:'security.review',
  }), { code:'DII_MAS_REVOKE_AUTHORIZER_REQUIRED' });
});

test('revocation rechecks active owner/admin membership in the tenant-bound organisation transactionally', async () => {
  const pool = poolFor();
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId,
    authorizeRevoke: async input => ({ authorized:true,...input,organisationId:'mdi_org_a',
      actorTenantMembershipVerified:true,actorPermissionVerified:true }),
  });
  await assert.equal(await registry.revoke({
    ...request,actorIdentityId:'mdi_admin_a',reasonCode:'security.review',
  }), false);
  assert.equal(pool.calls.some(call => call.sql.includes('organisation_memberships')), true);
});

const trustedTenantEvidence = {
  async verifyTenantBindingEvidence(input) {
    return { verified: true, tenantId: input.tenantId, authorityId: input.authorityId,
      organisationId: input.organisationId, actorIdentityId: input.actorIdentityId, evidenceRef: input.evidenceRef };
  },
  async verifyTenantBindingEvidenceHealthCheck() { return true; },
};
function principalResolutionPool(rows) {
  const calls = [];
  return {
    calls,
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (sql.includes('FROM mas_subject_identity_links l')) return { rows };
      throw new Error('Unexpected principal-resolution query: ' + sql);
    },
    async connect() { throw new Error('A transaction is not expected in subject resolution.'); },
  };
}

test('resolves an active person only through the exact active tenant, client and organisation bindings', async () => {
  const rows = [{
    mas_subject_ref: 'mas-subject-person-a',
    link_status: 'active', identity_status: 'active', service_status: null,
    service_organisation_id: null, organisation_id: 'mdi-org-a',
    client_binding_status: 'active', tenant_binding_status: 'active', tenant_binding_actor_identity_id: 'mdi_owner_a',
    tenant_binding_evidence_ref: 'tenant-evidence-a', organisation_status: 'active', organisation_owner_status: 'active', client_status: 'active',
    owner_status: 'active', owner_membership_status: 'active',
    principal_membership_status: 'active',
  }];
  const pool = principalResolutionPool(rows);
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId, ...trustedTenantEvidence });
  assert.deepEqual(await registry.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a', clientId: 'mdi_app_a',
  }), {
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a',
    clientId: 'mdi_app_a', status: 'active', subjectRef: 'mas-subject-person-a',
  });
  assert.deepEqual(pool.calls[0].values, ['tenant-a', authorityId, 'mdi_identity_a', 'mdi_app_a']);
  assert.match(pool.calls[0].sql, /mas_tenant_client_resource_bindings/);
  assert.match(pool.calls[0].sql, /mas_tenant_organisation_bindings/);
});

test('resolves active service identities only in their currently bound organisation', async () => {
  const rows = [{
    mas_subject_ref: 'mas-subject-service-a',
    link_status: 'active', identity_status: null, service_status: 'active',
    service_organisation_id: 'mdi-org-a', organisation_id: 'mdi-org-a',
    client_binding_status: 'active', tenant_binding_status: 'active',
    tenant_binding_actor_identity_id: 'mdi_owner_a', tenant_binding_evidence_ref: 'tenant-evidence-a',
    organisation_status: 'active', organisation_owner_status: 'active', client_status: 'active',
    owner_status: 'active', owner_membership_status: 'active',
    principal_membership_status: null,
  }];
  const registry = new PostgresMasSubjectReferenceRegistry(principalResolutionPool(rows), { authorityId, ...trustedTenantEvidence });
  const result = await registry.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'service', principalRef: 'mdi_service_a', clientId: 'mdi_app_a',
  });
  assert.equal(result.status, 'active');
  assert.equal(result.subjectRef, 'mas-subject-service-a');
});

test('returns privacy-safe disabled, not-found and ambiguous outcomes without subject references', async () => {
  const disabled = new PostgresMasSubjectReferenceRegistry(principalResolutionPool([{
    mas_subject_ref: 'must-not-leak', link_status: 'revoked', identity_status: 'active',
    service_status: null, service_organisation_id: null, organisation_id: 'mdi-org-a',
    client_binding_status: 'active', tenant_binding_status: 'active', tenant_binding_actor_identity_id: 'mdi_owner_a',
    tenant_binding_evidence_ref: 'tenant-evidence-a', organisation_status: 'active',
    client_status: 'active', owner_status: 'active', owner_membership_status: 'active',
    principal_membership_status: 'active',
  }]), { authorityId });
  const disabledResult = await disabled.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a', clientId: 'mdi_app_a',
  });
  assert.deepEqual(disabledResult, {
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a',
    clientId: 'mdi_app_a', status: 'disabled',
  });

  const missing = new PostgresMasSubjectReferenceRegistry(principalResolutionPool([]), { authorityId, ...trustedTenantEvidence });
  assert.equal((await missing.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_missing', clientId: 'mdi_app_a',
  })).status, 'not_found');

  const ambiguous = new PostgresMasSubjectReferenceRegistry(principalResolutionPool([
    { mas_subject_ref: 'subject-one', organisation_id: 'mdi-org-a' },
    { mas_subject_ref: 'subject-two', organisation_id: 'mdi-org-a' },
  ]), { authorityId, ...trustedTenantEvidence });
  const ambiguousResult = await ambiguous.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a', clientId: 'mdi_app_a',
  });
  assert.deepEqual(ambiguousResult, {
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a',
    clientId: 'mdi_app_a', status: 'ambiguous',
  });
});

test('does not resolve organisation principals through person or service mappings', async () => {
  const pool = principalResolutionPool([]);
  const registry = new PostgresMasSubjectReferenceRegistry(pool, { authorityId });
  assert.deepEqual(await registry.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'organisation', principalRef: 'mdi_org_a', clientId: 'mdi_app_a',
  }), {
    tenantId: 'tenant-a', principalType: 'organisation', principalRef: 'mdi_org_a',
    clientId: 'mdi_app_a', status: 'not_found',
  });
  assert.equal(pool.calls.length, 0);
});

test('fails closed when the independent tenant-binding evidence has been revoked', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(principalResolutionPool([{
    mas_subject_ref: 'must-not-leak', link_status: 'active', identity_status: 'active',
    service_status: null, service_organisation_id: null, organisation_id: 'mdi-org-a',
    client_binding_status: 'active', tenant_binding_status: 'active',
    tenant_binding_actor_identity_id: 'mdi_owner_a', tenant_binding_evidence_ref: 'tenant-evidence-a',
    organisation_status: 'active', organisation_owner_status: 'active', client_status: 'active', owner_status: 'active',
    owner_membership_status: 'active', principal_membership_status: 'active',
  }]), {
    authorityId,
    async verifyTenantBindingEvidence() { return { verified: false }; },
    async verifyTenantBindingEvidenceHealthCheck() { return true; },
  });
  assert.deepEqual(await registry.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a', clientId: 'mdi_app_a',
  }), {
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a',
    clientId: 'mdi_app_a', status: 'disabled',
  });
});

test('disables resolution when the tenant-bound organisation owner is inactive', async () => {
  const registry = new PostgresMasSubjectReferenceRegistry(principalResolutionPool([{
    mas_subject_ref: 'must-not-leak', link_status: 'active', identity_status: 'active',
    service_status: null, service_organisation_id: null, organisation_id: 'mdi-org-a',
    client_binding_status: 'active', tenant_binding_status: 'active',
    tenant_binding_actor_identity_id: 'mdi_owner_a', tenant_binding_evidence_ref: 'tenant-evidence-a',
    organisation_status: 'active', organisation_owner_status: 'suspended',
    client_status: 'active', owner_status: 'active', owner_membership_status: 'active',
    principal_membership_status: 'active',
  }]), { authorityId, ...trustedTenantEvidence });
  const result = await registry.resolvePrincipalReference({
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'mdi_identity_a', clientId: 'mdi_app_a',
  });
  assert.equal(result.status, 'disabled');
  assert.equal(Object.hasOwn(result, 'subjectRef'), false);
});
