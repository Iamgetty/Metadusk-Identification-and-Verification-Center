import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityOrganisationRegistry } from '../src/dii-state-authority-organisation-registry.mjs';

test('organisation registry delegates every operation to the configured tenant State Authority', async () => {
  const calls = [];
  let version = 1;
  const organisation = { organisationId:'mdi_org_0123456789abcdef0123456789abcdef',
    name:'Example Org',status:'active',createdAt:1798400000,updatedAt:1798400000,version };
  let members = [{identityId:'identity-owner-00000001',role:'owner',status:'active',joinedAt:1798400000}];
  const authority = {
    async createOrganisation(input) {
      calls.push(['create',input]);
      return {created:true,organisation,auditReceipt:{receiptId:'receipt-1'}};
    },
    async getOrganisation(input) { calls.push(['get',input]); return {status:'found',organisation}; },
    async listOrganisationsForIdentity(input) { calls.push(['list',input]); return {organisations:[organisation]}; },
    async getOrganisationMembers(input) { calls.push(['members',input]); return {members}; },
    async addOrganisationMember(input) {
      calls.push(['add',input]); const member={identityId:input.identityId,role:input.role,status:'active',joinedAt:1798400001};
      members=[...members,member]; return {added:true,member};
    },
    async updateOrganisationMemberRole(input) {
      calls.push(['role',input]); version += 1;
      const member={...members[1],role:input.role}; members=[members[0],member];
      organisation.version=version; return {updated:true,member,version};
    },
    async removeOrganisationMember(input) { calls.push(['remove',input]); version += 1; organisation.version=version; return {removed:true,version}; },
    async healthCheck(tenantId) { calls.push(['health',tenantId]); return {status:'ready',guarantees:{durableState:true,strictTenantIsolation:true}}; },
  };
  const registry = new DiiStateAuthorityOrganisationRegistry({authority,tenantId:'tenant-a'});
  const created = await registry.create({name:' Example Org ',ownerIdentityId:'identity-owner-00000001'});
  assert.equal(created.id,organisation.organisationId);
  assert.equal(created.name,'Example Org');
  assert.equal(await registry.healthCheck(),true);
  assert.equal((await registry.find(organisation.organisationId)).version,1);
  assert.equal((await registry.listForIdentity('identity-owner-00000001')).length,1);
  assert.equal((await registry.members(organisation.organisationId)).length,1);
  assert.equal((await registry.membership(organisation.organisationId,'identity-owner-00000001')).role,'owner');
  await registry.addMember(organisation.organisationId,'identity-member-00000001','member');
  await registry.updateRole(organisation.organisationId,'identity-member-00000001','developer');
  assert.equal(await registry.removeMember(organisation.organisationId,'identity-member-00000001'),true);
  assert.ok(calls.every(([,input]) => typeof input === 'string' ? input === 'tenant-a' : input.tenantId === 'tenant-a'));
  assert.deepEqual(calls.map(([operation])=>operation),['create','health','get','list','members','members','add','get','role','get','remove']);
});

test('organisation registry fails closed when durable provider operations are missing', () => {
  assert.throws(() => new DiiStateAuthorityOrganisationRegistry({
    authority:{},tenantId:'tenant-a',
  }), /provider and tenant are required/);
});
