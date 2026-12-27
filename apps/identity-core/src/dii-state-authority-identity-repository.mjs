import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const idempotencyKey = () => randomBytes(24).toString('base64url');

/**
 * IdentityRepository-compatible read/profile/status adapter for first-party DII.
 *
 * Identity creation and email/password lookup deliberately remain unavailable:
 * first-party identities are provisioned through the MAS registration contract,
 * while credentials and authentication are owned by MAS. This adapter never
 * stores credentials or falls back to process memory.
 */
export class DiiStateAuthorityIdentityRepository {
  constructor({ authority, tenantId }) {
    if (!authority || ['getIdentity', 'updateProfile', 'transitionIdentityStatus']
      .some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority identity provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async create() {
    throw fail('First-party identity provisioning must use the MAS-to-DII registration contract.',
      'DII_IDENTITY_PROVISIONING_REQUIRES_MAS');
  }

  async findByEmail() {
    throw fail('First-party identity lookup must use the MAS subject-resolution contract.',
      'DII_IDENTITY_LOOKUP_REQUIRES_MAS');
  }

  async findById(identityId) {
    const result = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    if (result.status === 'not_found') return null;
    const profile = result.profile ?? {};
    return {
      id: result.identityId,
      email: profile.primaryEmail ?? null,
      displayName: profile.displayName ?? '',
      status: result.status,
      createdAt: new Date(result.createdAt * 1000).toISOString(),
      updatedAt: new Date(result.updatedAt * 1000).toISOString(),
      profileVersion: result.profileVersion,
      statusVersion: result.statusVersion,
      subjectRef: result.subjectRef,
    };
  }

  async updateProfile(identityId, patch) {
    if (!patch || typeof patch.displayName !== 'string') {
      throw fail('Only a valid display name can be updated through DII.', 'INVALID_IDENTITY_PROFILE');
    }
    const current = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    if (current.status === 'not_found') return null;
    const result = await this.authority.updateProfile({
      tenantId: this.tenantId,
      identityId,
      expectedProfileVersion: current.profileVersion,
      profile: { displayName: patch.displayName.trim() },
      idempotencyKey: idempotencyKey(),
    });
    return {
      id: identityId,
      email: result.profile.primaryEmail ?? current.profile?.primaryEmail ?? null,
      displayName: result.profile.displayName,
      status: current.status,
      createdAt: new Date(current.createdAt * 1000).toISOString(),
      updatedAt: new Date().toISOString(),
      profileVersion: result.profileVersion,
      statusVersion: current.statusVersion,
      subjectRef: current.subjectRef,
    };
  }

  async setStatus(identityId, status) {
    if (!['active', 'suspended', 'closed'].includes(status)) {
      throw fail('Identity status is invalid.', 'INVALID_STATUS');
    }
    const current = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    if (current.status === 'not_found') return null;
    const targetStatus = status === 'closed' ? 'deleted' : status;
    const result = await this.authority.transitionIdentityStatus({
      tenantId: this.tenantId,
      identityId,
      expectedStatusVersion: current.statusVersion,
      status: targetStatus,
      reasonCode: status === 'closed' ? 'identity.closed' : 'identity.' + status,
      idempotencyKey: idempotencyKey(),
    });
    return {
      id: identityId,
      email: current.profile?.primaryEmail ?? null,
      displayName: current.profile?.displayName ?? '',
      status: result.status === 'deleted' ? 'closed' : result.status,
      createdAt: new Date(current.createdAt * 1000).toISOString(),
      updatedAt: new Date().toISOString(),
      profileVersion: current.profileVersion,
      statusVersion: result.statusVersion,
      subjectRef: current.subjectRef,
    };
  }
}

export default DiiStateAuthorityIdentityRepository;
