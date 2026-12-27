import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityIdentityRepository } from '../src/dii-state-authority-identity-repository.mjs';

const tenantId = 'metadusk-first-party';
const identityId = 'mdi_identity_0123456789abcdef';
const initial = {
  status: 'active',
  identityId,
  subjectRef: 'dii_sub_0123456789abcdef',
  profile: { primaryEmail: 'person@example.test', displayName: 'Person' },
  profileVersion: 1,
  statusVersion: 1,
  createdAt: 1798400000,
  updatedAt: 1798400000,
};

function fixture() {
  const calls = [];
  let record = structuredClone(initial);
  const authority = {
    async getIdentity(input) {
      calls.push(['getIdentity', input]);
      return record ? structuredClone(record) : { status: 'not_found' };
    },
    async updateProfile(input) {
      calls.push(['updateProfile', input]);
      assert.equal(input.expectedProfileVersion, record.profileVersion);
      record.profile = { ...record.profile, ...input.profile };
      record.profileVersion += 1;
      record.updatedAt += 1;
      return { updated: true, identityId, profile: input.profile, profileVersion: record.profileVersion };
    },
    async transitionIdentityStatus(input) {
      calls.push(['transitionIdentityStatus', input]);
      assert.equal(input.expectedStatusVersion, record.statusVersion);
      record.status = input.status;
      record.statusVersion += 1;
      record.updatedAt += 1;
      if (input.status === 'deleted') record = null;
      return { status: input.status, statusVersion: 2, lifecycleEventId: null };
    },
    async healthCheck(input) {
      calls.push(['healthCheck', input]);
      return { status: 'ready', guarantees: { durableState: true, strictTenantIsolation: true } };
    },
  };
  return { repository: new DiiStateAuthorityIdentityRepository({ authority, tenantId }), calls, authority };
}

test('identity reads are tenant-scoped and expose no MAS authentication material', async () => {
  const { repository, calls } = fixture();
  const identity = await repository.findById(identityId);
  assert.equal(identity.id, identityId);
  assert.equal(identity.email, 'person@example.test');
  assert.equal(identity.displayName, 'Person');
  assert.equal(identity.status, 'active');
  assert.equal('passwordHash' in identity, false);
  assert.equal(calls[0][1].tenantId, tenantId);
});

test('profile updates use State Authority optimistic profile versions', async () => {
  const { repository, calls } = fixture();
  const identity = await repository.updateProfile(identityId, { displayName: 'Updated Person' });
  const update = calls.find(([name]) => name === 'updateProfile')[1];
  assert.equal(update.expectedProfileVersion, 1);
  assert.deepEqual(update.profile, { displayName: 'Updated Person' });
  assert.equal(identity.displayName, 'Updated Person');
  assert.equal(identity.email, 'person@example.test');
  assert.equal('passwordHash' in update, false);
});

test('status transitions use State Authority versions and map close to deletion', async () => {
  const { repository, calls } = fixture();
  const suspended = await repository.setStatus(identityId, 'suspended');
  assert.equal(suspended.status, 'suspended');
  const transition = calls.find(([name]) => name === 'transitionIdentityStatus')[1];
  assert.equal(transition.expectedStatusVersion, 1);
  assert.equal(transition.status, 'suspended');
  assert.match(transition.reasonCode, /^identity\.lifecycle\./);
});

test('registration and email lookup fail closed rather than using local credentials or fallback state', async () => {
  const { repository } = fixture();
  await assert.rejects(repository.create({
    email: 'person@example.test', displayName: 'Person', passwordHash: 'must-not-persist',
  }), { code: 'DII_MAS_REGISTRATION_REQUIRED' });
  await assert.rejects(repository.findByEmail('person@example.test'), {
    code: 'DII_IDENTITY_EMAIL_LOOKUP_UNSUPPORTED',
  });
});

test('health check requires ready durable and tenant-isolated State Authority', async () => {
  const { repository } = fixture();
  assert.equal(await repository.healthCheck(), true);
  const degraded = new DiiStateAuthorityIdentityRepository({
    tenantId,
    authority: {
      async getIdentity() {},
      async updateProfile() {},
      async transitionIdentityStatus() {},
      async healthCheck() { return { status: 'degraded', guarantees: { durableState: true, strictTenantIsolation: true } }; },
    },
  });
  assert.equal(await degraded.healthCheck(), false);
});
