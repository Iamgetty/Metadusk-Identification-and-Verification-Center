import { randomBytes } from 'node:crypto';

const key = () => randomBytes(24).toString('base64url');

/** Versioned, audited organisation authorization policy; decisions remain DII-owned. */
export class DiiStateAuthorityAuthorizationPolicyRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || ['getAuthorizationPolicy','updateAuthorizationPolicy','healthCheck']
      .some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority authorization-policy provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async find(organisationId) {
    return this.authority.getAuthorizationPolicy({ tenantId: this.tenantId, organisationId });
  }

  async replace({ organisationId, ownerIdentityId, expectedVersion, rules, idempotencyKey = key() }) {
    if (typeof idempotencyKey !== 'string' || !/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey)) {
      throw Object.assign(new Error('A valid authorization-policy idempotency key is required.'), { code: 'INVALID_IDEMPOTENCY_KEY' });
    }
    return this.authority.updateAuthorizationPolicy({
      tenantId: this.tenantId, organisationId, ownerIdentityId,
      expectedVersion, rules, idempotencyKey,
    });
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
