import { createHash, randomBytes } from 'node:crypto';

const key = () => randomBytes(24).toString('base64url');
const stableId = (prefix, tenantId, idempotencyKey) => prefix + createHash('sha256').update(tenantId).update('\\0').update(idempotencyKey).digest('hex').slice(0, 32);
const publicService = value => {
  if (!value || typeof value !== 'object' || typeof value.serviceIdentityId !== 'string') return null;
  const { serviceIdentityId, ...metadata } = value;
  return { id: serviceIdentityId, subjectRef: serviceIdentityId, ...metadata };
};

/**
 * Durable non-secret service-principal metadata.
 * MAS exclusively owns service credentials, client secrets, tokens and rotation.
 */
export class DiiStateAuthorityServiceIdentityRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || [
      'createServiceIdentityMetadata','getServiceIdentityMetadata',
      'listServiceIdentityMetadataForOrganisation','updateServiceIdentityMetadata',
      'revokeServiceIdentityMetadata','healthCheck',
    ].some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority service-identity provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async create({ ownerIdentityId, organisationId, name, description = '', idempotencyKey = key() }) {
    if (typeof idempotencyKey !== 'string' || !/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey)) {
      throw Object.assign(new Error('A valid service-identity metadata idempotency key is required.'), { code: 'INVALID_IDEMPOTENCY_KEY' });
    }
    const serviceIdentityId = stableId('mdi_svc_', this.tenantId, idempotencyKey);
    const result = await this.authority.createServiceIdentityMetadata({
      tenantId: this.tenantId,
      serviceIdentity: { serviceIdentityId, ownerIdentityId, organisationId, name, description },
      idempotencyKey,
    });
    return publicService(result.serviceIdentity);
  }

  async find(serviceIdentityId) {
    const result = await this.authority.getServiceIdentityMetadata({
      tenantId: this.tenantId, serviceIdentityId,
    });
    return result.status === 'found' ? publicService(result.serviceIdentity) : null;
  }

  async listForOrganisation(organisationId) {
    const result = await this.authority.listServiceIdentityMetadataForOrganisation({
      tenantId: this.tenantId, organisationId,
    });
    return result.serviceIdentities.map(publicService);
  }

  async update(serviceIdentityId, ownerIdentityId, patch) {
    const current = await this.find(serviceIdentityId);
    if (!current || current.ownerIdentityId !== ownerIdentityId || current.status !== 'active') return null;
    const result = await this.authority.updateServiceIdentityMetadata({
      tenantId: this.tenantId, serviceIdentityId, ownerIdentityId,
      expectedVersion: current.version, patch, idempotencyKey: key(),
    });
    return publicService(result.serviceIdentity);
  }

  async revoke(serviceIdentityId, ownerIdentityId) {
    const current = await this.find(serviceIdentityId);
    if (!current || current.ownerIdentityId !== ownerIdentityId) return false;
    if (current.status === 'revoked') return true;
    await this.authority.revokeServiceIdentityMetadata({
      tenantId: this.tenantId, serviceIdentityId, ownerIdentityId,
      expectedVersion: current.version, idempotencyKey: key(),
    });
    return true;
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
