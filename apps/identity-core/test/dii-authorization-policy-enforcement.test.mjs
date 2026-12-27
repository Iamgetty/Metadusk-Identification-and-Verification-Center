import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthorizationService } from '../src/authorization-service.mjs';

const organisationId = 'mdi_org_' + 'a'.repeat(32);
const identityId = 'mdi_identity_00000001';
const serviceIdentityId = 'mdi_svc_' + 'b'.repeat(32);
const readyOrganisation = { id: organisationId, status: 'active' };
const readyMembership = { identityId, role: 'member', status: 'active' };
const readyService = { id: serviceIdentityId, status: 'active', organisationId, scopes: ['organisation:read'] };

function fixture({ policyResult = { status: 'found', policy: { version: 4, rules: [] } }, policyError = null } = {}) {
  const policies = {
    async find() { if (policyError) throw policyError; return policyResult; },
  };
  return new AuthorizationService({
    organisationRegistry: {
      async find() { return readyOrganisation; },
      async membership() { return readyMembership; },
    },
    serviceIdentityRegistry: { async find() { return readyService; } },
    authorizationPolicyRegistry: policies,
  });
}

test('durable policy allow grants only the exact subject and permission at the stored version', async () => {
  const service = fixture({ policyResult: { status: 'found', policy: {
    version: 7, rules: [{ subjectType: 'identity', subjectId: identityId,
      permission: 'organisation:read', effect: 'allow' }],
  } } });
  const result = await service.decide({ identityId, organisationId, permission: 'organisation:read' });
  assert.equal(result.allowed, true);
  assert.equal(result.reason, 'policy_allow');
  assert.equal(result.policyVersion, '7');
});

test('durable policy denies by default and an explicit deny overrides an allow', async () => {
  const service = fixture({ policyResult: { status: 'found', policy: {
    version: 8, rules: [
      { subjectType: 'identity', subjectId: identityId, permission: 'organisation:read', effect: 'allow' },
      { subjectType: 'identity', subjectId: identityId, permission: 'organisation:read', effect: 'deny' },
    ],
  } } });
  const denied = await service.decide({ identityId, organisationId, permission: 'organisation:read' });
  assert.equal(denied.allowed, false);
  assert.equal(denied.reason, 'policy_explicit_deny');
  const defaultDenied = await service.decide({ identityId, organisationId, permission: 'members:manage' });
  assert.equal(defaultDenied.allowed, false);
  assert.equal(defaultDenied.reason, 'policy_no_matching_allow');
});

test('service-principal policies require an active service in the same organisation', async () => {
  const service = fixture({ policyResult: { status: 'found', policy: {
    version: 9, rules: [{ subjectType: 'service', subjectId: serviceIdentityId,
      permission: 'organisation:read', effect: 'allow' }],
  } } });
  const result = await service.decide({ serviceIdentityId, organisationId, permission: 'organisation:read' });
  assert.equal(result.allowed, true);
  assert.equal(result.subjectType, 'service');
});

test('missing, malformed or unavailable durable policy fails closed without RBAC fallback', async () => {
  for (const config of [
    { policyResult: { status: 'not_found' } },
    { policyResult: { status: 'found', policy: { version: 0, rules: [] } } },
    { policyError: new Error('unavailable') },
  ]) {
    const service = fixture(config);
    const result = await service.decide({ identityId, organisationId, permission: 'organisation:read' });
    assert.equal(result.allowed, false);
    assert.ok(result.reason.startsWith('authorization_policy_'));
  }
});

test('legacy RBAC and service scopes remain unchanged when no durable policy provider is configured', async () => {
  const service = new AuthorizationService({
    organisationRegistry: {
      async find() { return readyOrganisation; },
      async membership() { return readyMembership; },
    },
    serviceIdentityRegistry: { async find() { return readyService; } },
  });
  assert.equal((await service.decide({ identityId, organisationId, permission: 'organisation:read' })).allowed, true);
  assert.equal((await service.decide({ serviceIdentityId, organisationId, permission: 'organisation:read' })).allowed, true);
  assert.equal((await service.decide({ serviceIdentityId, organisationId, permission: 'members:manage' })).allowed, false);
});

test('policy-enabled catalogue identifies per-organisation policy version scope', () => {
  const catalogue = fixture().catalogue();
  assert.equal(catalogue.policyVersion, '1');
  assert.equal(catalogue.policyScope, 'per-organisation');
});
