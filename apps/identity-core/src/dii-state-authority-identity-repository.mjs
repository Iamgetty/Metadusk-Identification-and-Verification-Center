import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const idempotencyKey = () => randomBytes(24).toString('base64url');

function toIso(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error('DII State Authority identity timestamp is invalid.');
  }
  return new Date(value * 1000).toISOString();
}

function publicIdentity(value) {
  if (!value || typeof value !== 'object' || !['active', 'suspended'].includes(value.status) ||
      !value.profile || typeof value.profile !== 'object') return null;
  const { identityId, profile, status, createdAt, updatedAt } = value;
  return {
    id: identityId,
    email: typeof profile.primaryEmail === 'string' ? profile.primaryEmail : null,
    displayName: typeof profile.displayName === 'string' ? profile.displayName : '',
    status,
    createdAt: toIso(createdAt),
    updatedAt: toIso(updatedAt),
    emailVerifiedAt: null,
  };
}

/**
 * Read/profile/lifecycle adapter for first-party DII identities.
 *
 * Registration and email-based authentication deliberately remain outside
 * this repository: MAS owns credentials and the State Authority currently
 * exposes neither a password-registration operation nor an email index.
 * Unsupported methods fail closed rather than falling back to local state.
 */
export class DiiStateAuthorityIdentityRepository {
  constructor({ authority, tenantId }) {
    if (!authority || ['getIdentity', 'updateProfile', 'transitionIdentityStatus', 'healthCheck']
      .some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority identity provider and valid tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async create() {
    throw fail('First-party identity registration must be completed through MAS.', 'DII_MAS_REGISTRATION_REQUIRED');
  }

  async findByEmail() {
    throw fail('Email lookup is not available in the DII State Authority contract.', 'DII_IDENTITY_EMAIL_LOOKUP_UNSUPPORTED');
  }

  async findById(identityId) {
    if (typeof identityId !== 'string' || identityId.length < 16 || identityId.length > 256) {
      throw fail('Identity reference is invalid.', 'INVALID_IDENTITY_REFERENCE');
    }
    const result = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    return result?.status === 'active' || result?.status === 'suspended'
      ? publicIdentity(result)
      : null;
  }

  async updateProfile(identityId, patch) {
    const current = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    if (!current || !['active', 'suspended'].includes(current.status)) return null;
    if (!patch || typeof patch.displayName !== 'string') {
      throw fail('Only a display-name update is supported by the DII State Authority.', 'INVALID_IDENTITY_PROFILE');
    }
    await this.authority.updateProfile({
      tenantId: this.tenantId,
      identityId,
      expectedProfileVersion: current.profileVersion,
      profile: { displayName: patch.displayName },
      idempotencyKey: idempotencyKey(),
    });
    return this.findById(identityId);
  }

  async setStatus(identityId, requestedStatus) {
    const targetStatus = requestedStatus === 'closed' ? 'deleted' : requestedStatus;
    if (!['active', 'suspended', 'deleted'].includes(targetStatus)) {
      throw fail('Identity status is invalid.', 'INVALID_STATUS');
    }
    const current = await this.authority.getIdentity({ tenantId: this.tenantId, identityId });
    if (!current || !['active', 'suspended'].includes(current.status)) return null;
    if (current.status === targetStatus) return publicIdentity(current);
    await this.authority.transitionIdentityStatus({
      tenantId: this.tenantId,
      identityId,
      expectedStatusVersion: current.statusVersion,
      status: targetStatus,
      reasonCode: 'identity.lifecycle.' + targetStatus,
      idempotencyKey: idempotencyKey(),
    });
    if (targetStatus === 'deleted') {
      return { ...publicIdentity(current), status: 'closed', updatedAt: new Date().toISOString() };
    }
    return this.findById(identityId);
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' &&
      result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
