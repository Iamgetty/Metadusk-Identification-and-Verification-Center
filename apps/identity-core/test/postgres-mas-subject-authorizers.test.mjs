import test from 'node:test';
import assert from 'node:assert/strict';
import { createPostgresMasSubjectAuthorizers } from '../src/postgres-mas-subject-authorizers.mjs';

const input = Object.freeze({
  tenantId: 'tenant-a', authorityId: 'mas-authority-a', subjectRef: 'opaque-subject-a',
  identityId: 'identity-a', serviceIdentityId: null, linkedByIdentityId: 'admin-a',
  evidenceRef: 'evidence-case-a',
});
function fixture({ binding = { tenantId: 'tenant-a', authorityId: 'mas-authority-a', organisationId: 'org-a', status: 'active' },
  actor = { id: 'admin-a', status: 'active' }, actorMembership = { status: 'active', role: 'admin' },
  principal = { id: 'identity-a', status: 'active' }, principalMembership = { status: 'active', role: 'member' },
  evidence = { verified: true, tenantId: 'tenant-a', authorityId: 'mas-authority-a', subjectRef: 'opaque-subject-a',
    identityId: 'identity-a', serviceIdentityId: null, evidenceRef: 'evidence-case-a', actorIdentityId: 'admin-a', organisationId: 'org-a' } } = {}) {
  const calls = [];
  const authorizers = createPostgresMasSubjectAuthorizers({
    tenantOrganisationRegistry: {
      async resolve(request) { calls.push(['tenant', request]); return binding; },
      async healthCheck() { return true; },
    },
    organisationRegistry: {
      async healthCheck() { return true; },
      async find(id) { calls.push(['organisation', id]); return { id, status: 'active' }; },
      async membership(org, identity) {
        calls.push(['membership', org, identity]);
        return identity === 'admin-a' ? actorMembership : principalMembership;
      },
    },
    identityRepository: {
      async healthCheck() { return true; },
      async findById(id) { calls.push(['identity', id]); return id === 'admin-a' ? actor : principal; },
    },
    serviceIdentityRegistry: { async find() { return null; }, async healthCheck() { return true; } },
    evidenceVerifier: {
      async verifyMasSubjectLink(request) { calls.push(['evidence', request]); return evidence; },
      async healthCheck() { return true; },
    },
  });
  return { authorizers, calls };
}

test('authorizes only exact tenant-bound person links with active principal, admin actor and verified evidence', async () => {
  const { authorizers, calls } = fixture();
  const result = await authorizers.authorizeLink(input);
  assert.equal(result.authorized, true);
  assert.equal(result.principalTenantBindingVerified, true);
  assert.equal(result.actorTenantMembershipVerified, true);
  assert.equal(result.actorPermissionVerified, true);
  assert.equal(result.evidenceVerified, true);
  assert.equal(calls.some(([kind]) => kind === 'evidence'), true);
});

test('fails closed for absent/cross-tenant binding, inactive actor or principal, and unverified evidence', async () => {
  const variants = [
    { binding: null },
    { binding: { tenantId: 'tenant-b', authorityId: 'mas-authority-a', organisationId: 'org-a', status: 'active' } },
    { actor: { id: 'admin-a', status: 'suspended' } },
    { actorMembership: { status: 'revoked', role: 'admin' } },
    { actorMembership: { status: 'active', role: 'member' } },
    { principal: { id: 'identity-a', status: 'suspended' } },
    { principalMembership: { status: 'revoked', role: 'member' } },
    { evidence: { verified: false } },
    { evidence: { verified: true, tenantId: 'tenant-b' } },
    { evidence: { verified: true, actorIdentityId: 'other-admin' } },
    { evidence: { verified: true, organisationId: 'other-org' } },
  ];
  for (const variant of variants) {
    const { authorizers } = fixture(variant);
    const result = await authorizers.authorizeLink(input);
    assert.equal(result.authorized, false);
    assert.notEqual(result.evidenceVerified, true);
  }
});

test('authorizes service identities only when active in the tenant-bound organisation', async () => {
  const serviceInput = { ...input, identityId: null, serviceIdentityId: 'service-a' };
  const authorizers = createPostgresMasSubjectAuthorizers({
    tenantOrganisationRegistry: { resolve: async () => ({ tenantId:'tenant-a',authorityId:'mas-authority-a',organisationId:'org-a',status:'active' }), healthCheck: async()=>true },
    organisationRegistry: {
      healthCheck: async()=>true,
      find: async id => ({ id, status:'active' }),
      membership: async (_org,id) => id === 'admin-a' ? { status:'active',role:'owner' } : null,
    },
    identityRepository: { findById: async id => id === 'admin-a' ? { id,status:'active' } : null, healthCheck: async()=>true },
    serviceIdentityRegistry: { find: async () => ({ id:'service-a',status:'active',organisationId:'org-a' }), healthCheck: async()=>true },
    evidenceVerifier: {
      verifyMasSubjectLink: async request => ({ verified:true,tenantId:request.tenantId,authorityId:request.authorityId,
        subjectRef:request.subjectRef,identityId:request.identityId,serviceIdentityId:request.serviceIdentityId,
        evidenceRef:request.evidenceRef,actorIdentityId:request.actorIdentityId,organisationId:request.organisationId }),
      healthCheck: async()=>true,
    },
  });
  const result = await authorizers.authorizeLink(serviceInput);
  assert.equal(result.authorized,true);
  assert.equal(result.principalTenantBindingVerified,true);
});

test('revocation requires active owner/admin membership in the same tenant-bound organisation', async () => {
  const { authorizers } = fixture();
  const result = await authorizers.authorizeRevoke({
    tenantId:'tenant-a',authorityId:'mas-authority-a',subjectRef:'opaque-subject-a',
    actorIdentityId:'admin-a',reasonCode:'security.review',
  });
  assert.equal(result.authorized,true);
  assert.equal(result.actorTenantMembershipVerified,true);
  assert.equal(result.actorPermissionVerified,true);
  const denied = fixture({ actorMembership:{status:'active',role:'member'} });
  assert.equal((await denied.authorizers.authorizeRevoke({
    tenantId:'tenant-a',authorityId:'mas-authority-a',subjectRef:'opaque-subject-a',
    actorIdentityId:'admin-a',reasonCode:'security.review',
  })).authorized,false);
});

test('provider readiness requires both tenant binding storage and evidence verifier readiness', async () => {
  const { authorizers } = fixture();
  assert.equal(await authorizers.healthCheck(),true);
});
