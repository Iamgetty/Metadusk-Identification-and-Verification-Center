import { createHash } from 'node:crypto';

function requiredText(value, name, max) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
    throw new TypeError(name + ' must be a bounded, non-empty canonical string.');
  }
}

function epochSeconds(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError(name + ' must be Unix epoch seconds.');
  return value;
}

/**
 * Durable one-time correlation guard for requests already authenticated by
 * MAS mTLS, RFC 9421, body-digest and freshness verification.
 */
export class DiiStateAuthorityAuthorizationRequestReplayRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || ['consumeAuthorizationReplay','pruneAuthorizationReplay','healthCheck']
      .some(method => typeof authority[method] !== 'function') ||
      typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority replay provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async consume({ keyId, correlationId, signatureCreated, signatureExpires, rawBody } = {}) {
    requiredText(keyId, 'keyId', 256);
    requiredText(correlationId, 'correlationId', 256);
    epochSeconds(signatureCreated, 'signatureCreated');
    epochSeconds(signatureExpires, 'signatureExpires');
    if (signatureExpires <= signatureCreated) throw new TypeError('Signature expiry must follow signature creation.');
    if (!(rawBody instanceof Uint8Array)) throw new TypeError('Exact verified raw request body bytes are required.');
    const requestBodySha256 = createHash('sha256').update(rawBody).digest('hex');
    const result = await this.authority.consumeAuthorizationReplay({
      tenantId: this.tenantId, keyId, correlationId, signatureCreated, signatureExpires, requestBodySha256,
    });
    return result.consumed === true;
  }

  async pruneExpired({ safeBefore } = {}) {
    if (!(safeBefore instanceof Date) || !Number.isFinite(safeBefore.getTime()) || safeBefore.getTime() > Date.now()) {
      throw new TypeError('A policy-approved safeBefore Date is required.');
    }
    const result = await this.authority.pruneAuthorizationReplay({
      tenantId: this.tenantId, safeBefore: Math.floor(safeBefore.getTime() / 1000),
    });
    return result.pruned;
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
