import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiStateAuthorityIdentityRepository } from '../src/dii-state-authority-identity-repository.mjs';

const identity = () => ({
  status: 'active', identityId: 'mdi_identity_1234567890',
  subjectRef: 'mdi_subject_1234567890', profile: { displayName: 'Ada', primaryEmail: 'ada@example.test' },
  profileVersion: 3, statusVersion: 2, createdAt: 1_700_000_000, updatedAt: 1_700_000_100,
});

test('requires a tenant-scoped State Authority provider', () => {
  assert.throws(() => new DiiStateAuthorityIdentityRepository({ authority: {}, tenantId: 'tenant' }), TypeError);
  assert.throws(() => new DiiStateAuthorityIdentityRepository({
    authority: { getIdentity() {}, updateProfile() {}, transitionIdentityStatus() {} }, tenantId: '../bad',
  }), TypeError);
});

test('does not provision identities or look them up by email outside MAS', async () => {
  const repository = new DiiStateAuthorityIdentityRepository({
    authority: { getIdentity() {}, updateProfile() {}, transitionIdentityStatus() {} }, tenantId: 'tenant-a',
  });
  await assert.rejects(repository.create({ email: 'a@b.test', passwordHash: 'secret' }),
    error => error.code === 'DII_IDENTITY_PROVISIONING_REQUIRES_MAS');
  await assert.rejects(repository.findByEmail('a@b.test'),
    error => error.code === 'DII_IDENTITY_LOOKUP_REQUIRES_MAS');
});

test('maps durable identity reads without exposing authentication material', async () => {
  const repository = new DiiStateAuthorityIdentityRepository({
    tenantId: 'tenant-a',
    authority: { async getIdentity(input) {
      assert.deepEqual(input, { tenantId: 'tenant-a', identityId: 'mdi_identity_1234567890' });
      return identity();
    }, async updateProfile() {}, async transitionIdentityStatus() {} },
  });
  const result = await repository.findById('mdi_identity_1234567890');
  assert.equal(result.id, 'mdi_identity_1234567890');
  assert.equal(result.email, 'ada@example.test');
  assert.equal(result.displayName, 'Ada');
  assert.equal(result.status, 'active');
  assert.equal('passwordHash' in result, false);
  assert.equal('credentials' in result, false);
});

test('uses authority profile version for compare-and-set updates', async () => {
  let update;
  const repository = new DiiStateAuthorityIdentityRepository({
    tenantId: 'tenant-a',
    authority: {
      async getIdentity() { return identity(); },
      async updateProfile(input) { update = input; return { updated: true, profile: { displayName: 'Ada Lovelace' }, profileVersion: 4 }; },
      async transitionIdentityStatus() {},
    },
  });
  const result = await repository.updateProfile('mdi_identity_1234567890', { displayName: 'Ada Lovelace' });
  assert.equal(update.expectedProfileVersion, 3);
  assert.deepEqual(update.profile, { displayName: 'Ada Lovelace' });
  assert.equal(update.tenantId, 'tenant-a');
  assert.equal(result.profileVersion, 4);
});

test('uses authority status version for lifecycle transitions', async () => {
  let transition;
  const repository = new DiiStateAuthorityIdentityRepository({
    tenantId: 'tenant-a',
    authority: {
      async getIdentity() { return identity(); },
      async updateProfile() {},
      async transitionIdentityStatus(input) { transition = input; return { status: 'suspended', statusVersion: 3 }; },
    },
  });
  const result = await repository.setStatus('mdi_identity_1234567890', 'suspended');
  assert.equal(transition.expectedStatusVersion, 2);
  assert.equal(transition.reasonCode, 'identity.suspended');
  assert.equal(result.status, 'suspended');
  assert.equal(result.statusVersion, 3);
});

test('returns null for an unknown identity', async () => {
  const repository = new DiiStateAuthorityIdentityRepository({
    tenantId: 'tenant-a',
    authority: { async getIdentity() { return { status: 'not_found' }; }, async updateProfile() {}, async transitionIdentityStatus() {} },
  });
  assert.equal(await repository.findById('mdi_identity_1234567890'), null);
  assert.equal(await repository.updateProfile('mdi_identity_1234567890', { displayName: 'Ada' }), null);
  assert.equal(await repository.setStatus('mdi_identity_1234567890', 'suspended'), null);
});
