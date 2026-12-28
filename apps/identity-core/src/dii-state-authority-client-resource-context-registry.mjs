import { randomBytes } from 'node:crypto';

function canonicalHttpsUrl(value, name) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 512 || value.trim() !== value) {
    throw new TypeError(name + ' must be a bounded canonical HTTPS URL.');
  }
  let url;
  try { url = new URL(value); } catch { throw new TypeError(name + ' must be an absolute HTTPS URL.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || (url.href !== value && url.origin !== value)) {
    throw new TypeError(name + ' must be an absolute HTTPS URL without credentials or fragments.');
  }
}

export class DiiStateAuthorityClientResourceContextRegistry {
  constructor({ authority, tenantId, authorityId }) {
    if (!authority || ['bindClientResource','resolveClientResourceContext','revokeClientResource','healthCheck']
      .some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId) ||
      typeof authorityId !== 'string' || authorityId.length < 1 || authorityId.length > 128 ||
      authorityId.trim() !== authorityId) {
      throw new TypeError('A DII State Authority client/resource provider, tenant and explicit MAS authority ID are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
    this.authorityId = authorityId;
  }

  async bind({ clientId, audience, resource, actorIdentityId } = {}) {
    if (typeof clientId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(clientId) ||
        typeof actorIdentityId !== 'string' || actorIdentityId.length < 16 || actorIdentityId.length > 256) {
      throw new TypeError('A DII application client and active organisation administrator are required.');
    }
    canonicalHttpsUrl(audience, 'audience');
    canonicalHttpsUrl(resource, 'resource');
    const result = await this.authority.bindClientResource({
      tenantId: this.tenantId, authorityId: this.authorityId, clientId, audience, resource,
      actorIdentityId, idempotencyKey: randomBytes(24).toString('base64url'),
    });
    return result.binding;
  }

  async resolve({ tenantId = this.tenantId, clientId, audience, resource } = {}) {
    if (tenantId !== this.tenantId) return { status: 'not_found' };
    canonicalHttpsUrl(audience, 'audience');
    canonicalHttpsUrl(resource, 'resource');
    return this.authority.resolveClientResourceContext({
      tenantId, authorityId: this.authorityId, clientId, audience, resource,
    });
  }

  async revoke({ clientId, audience, resource, actorIdentityId, expectedVersion } = {}) {
    canonicalHttpsUrl(audience, 'audience');
    canonicalHttpsUrl(resource, 'resource');
    const result = await this.authority.revokeClientResource({
      tenantId: this.tenantId, authorityId: this.authorityId, clientId, audience, resource,
      actorIdentityId, expectedVersion, idempotencyKey: randomBytes(24).toString('base64url'),
    });
    return result.revoked === true;
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
