import { randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const idempotencyKey = () => randomBytes(24).toString('base64url');
const publicOrganisation = value => {
  if (!value || typeof value !== 'object') return null;
  const { organisationId, name, status, createdAt, updatedAt, version } = value;
  return { id: organisationId, name, status, createdAt: new Date(createdAt * 1000).toISOString(),
    updatedAt: new Date(updatedAt * 1000).toISOString(), version };
};

/**
 * Durable organisation registry backed exclusively by the tenant-partitioned
 * DII State Authority. It never falls back to process memory.
 */
export class DiiStateAuthorityOrganisationRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || ['createOrganisation','getOrganisation','listOrganisationsForIdentity',
        'getOrganisationMembers','addOrganisationMember','updateOrganisationMemberRole',
        'removeOrganisationMember','healthCheck'].some(method => typeof authority[method] !== 'function') ||
        typeof tenantId !== 'string' || tenantId.length < 1) {
      throw new TypeError('A DII State Authority organisation provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async create({ name, ownerIdentityId }) {
    if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 120 ||
        typeof ownerIdentityId !== 'string' || ownerIdentityId.length < 16) {
      throw fail('Organisation details are invalid.', 'INVALID_ORGANISATION');
    }
    const organisationId = 'mdi_org_' + randomBytes(16).toString('hex');
    const result = await this.authority.createOrganisation({
      tenantId: this.tenantId, organisationId, ownerIdentityId,
      name: name.trim(), idempotencyKey: idempotencyKey(),
    });
    return publicOrganisation(result.organisation);
  }

  async find(organisationId) {
    const result = await this.authority.getOrganisation({ tenantId: this.tenantId, organisationId });
    return result.status === 'found' ? publicOrganisation(result.organisation) : null;
  }

  async listForIdentity(identityId) {
    const result = await this.authority.listOrganisationsForIdentity({ tenantId: this.tenantId, identityId });
    return result.organisations.map(publicOrganisation);
  }

  async members(organisationId) {
    const result = await this.authority.getOrganisationMembers({ tenantId: this.tenantId, organisationId });
    return result.status === 'not_found' ? null : result.members.map(member => ({
      identityId: member.identityId, role: member.role, status: member.status,
      joinedAt: new Date(member.joinedAt * 1000).toISOString(),
    }));
  }

  async membership(organisationId, identityId) {
    const members = await this.members(organisationId);
    return members?.find(member => member.identityId === identityId && member.status === 'active') ?? null;
  }

  async addMember(organisationId, identityId, role) {
    if (!['admin', 'developer', 'member'].includes(role)) {
      throw fail('Organisation role is invalid.', 'INVALID_ORGANISATION_ROLE');
    }
    const result = await this.authority.addOrganisationMember({
      tenantId: this.tenantId, organisationId, identityId, role, idempotencyKey: idempotencyKey(),
    });
    return { ...result.member, joinedAt: new Date(result.member.joinedAt * 1000).toISOString() };
  }

  async updateRole(organisationId, identityId, role) {
    const organisation = await this.find(organisationId);
    if (!organisation) return null;
    const result = await this.authority.updateOrganisationMemberRole({
      tenantId: this.tenantId, organisationId, identityId, role,
      expectedVersion: organisation.version, idempotencyKey: idempotencyKey(),
    });
    return { ...result.member, joinedAt: new Date(result.member.joinedAt * 1000).toISOString() };
  }

  async removeMember(organisationId, identityId) {
    const organisation = await this.find(organisationId);
    if (!organisation) return false;
    await this.authority.removeOrganisationMember({
      tenantId: this.tenantId, organisationId, identityId,
      expectedVersion: organisation.version, idempotencyKey: idempotencyKey(),
    });
    return true;
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.strictTenantIsolation === true &&
      result.guarantees?.durableState === true;
  }
}
