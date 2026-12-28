import { createHash, randomBytes } from 'node:crypto';

const fail = (message, code) => Object.assign(new Error(message), { code });
const key = () => randomBytes(24).toString('base64url');
const stableId = (prefix, tenantId, idempotencyKey) => prefix + createHash('sha256').update(tenantId).update('\\0').update(idempotencyKey).digest('hex').slice(0, 32);
const publicApplication = value => {
  if (!value || typeof value !== 'object' || typeof value.applicationId !== 'string') return null;
  const { applicationId, ...metadata } = value;
  return { id: applicationId, clientId: applicationId, ...metadata };
};

/**
 * Durable non-secret application metadata registry for first-party DII.
 * MAS remains the sole authority for client credentials and OAuth/OIDC.
 */
export class DiiStateAuthorityApplicationRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || [
      'createApplicationMetadata','getApplicationMetadata','listApplicationMetadataForOrganisation',
      'updateApplicationMetadata','revokeApplicationMetadata','healthCheck',
    ].some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority application provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async createMetadata({ ownerIdentityId, organisationId, name, type, redirectUris, scopes = [], idempotencyKey = key() }) {
    if (typeof idempotencyKey !== 'string' || !/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey)) {
      throw fail('A valid application metadata idempotency key is required.', 'INVALID_IDEMPOTENCY_KEY');
    }
    const applicationId = stableId('mdi_app_', this.tenantId, idempotencyKey);
    const result = await this.authority.createApplicationMetadata({
      tenantId: this.tenantId,
      application: { applicationId, organisationId, ownerIdentityId, name, type, redirectUris, scopes },
      idempotencyKey,
    });
    return publicApplication(result.application);
  }

  async find(applicationId) {
    const result = await this.authority.getApplicationMetadata({
      tenantId: this.tenantId, applicationId,
    });
    return result.status === 'found' ? publicApplication(result.application) : null;
  }

  async listForOrganisation(organisationId) {
    const result = await this.authority.listApplicationMetadataForOrganisation({
      tenantId: this.tenantId, organisationId,
    });
    return result.applications.map(publicApplication);
  }

  async update(applicationId, ownerIdentityId, patch) {
    const current = await this.find(applicationId);
    if (!current || current.ownerIdentityId !== ownerIdentityId || current.status !== 'active') return null;
    const result = await this.authority.updateApplicationMetadata({
      tenantId: this.tenantId, applicationId, ownerIdentityId,
      expectedVersion: current.version, patch, idempotencyKey: key(),
    });
    return publicApplication(result.application);
  }

  async revoke(applicationId, ownerIdentityId) {
    const current = await this.find(applicationId);
    if (!current || current.ownerIdentityId !== ownerIdentityId) return false;
    if (current.status === 'revoked') return true;
    await this.authority.revokeApplicationMetadata({
      tenantId: this.tenantId, applicationId, ownerIdentityId,
      expectedVersion: current.version, idempotencyKey: key(),
    });
    return true;
  }

  async authenticate() {
    throw fail('Application credentials are owned and verified by MAS.', 'DII_MAS_APPLICATION_CREDENTIALS_REQUIRED');
  }

  async rotate() {
    throw fail('Application credential rotation must be completed through MAS.', 'DII_MAS_APPLICATION_CREDENTIALS_REQUIRED');
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
