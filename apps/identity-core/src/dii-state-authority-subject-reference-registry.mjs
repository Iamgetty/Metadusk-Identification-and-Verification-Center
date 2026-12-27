/**
 * Resolves DII-issued immutable subject references directly against the
 * tenant-partitioned DII State Authority. It stores no local identity map.
 */
export class DiiStateAuthoritySubjectReferenceRegistry {
  constructor({ authority, tenantId }) {
    if (!authority || typeof authority.resolveDiiSubjectReference !== 'function' ||
        typeof authority.healthCheck !== 'function' ||
        typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
      throw new TypeError('A DII State Authority subject-reference provider and tenant are required.');
    }
    this.authority = authority;
    this.tenantId = tenantId;
  }

  async resolve({ tenantId = this.tenantId, subjectRef } = {}) {
    if (tenantId !== this.tenantId || typeof subjectRef !== 'string' ||
        subjectRef.length < 16 || subjectRef.length > 256 || subjectRef.trim() !== subjectRef) {
      return { status: 'not_found' };
    }
    const result = await this.authority.resolveDiiSubjectReference({ tenantId, subjectRef });
    if (!result || !['active','disabled','not_found','ambiguous'].includes(result.status)) {
      throw new Error('DII State Authority returned an invalid subject-reference result.');
    }
    if (result.status !== 'active') return { status: result.status };
    if (result.tenantId !== this.tenantId || result.subjectRef !== subjectRef ||
        !['person','service'].includes(result.principalType) ||
        (result.principalType === 'person' && (typeof result.identityId !== 'string' || typeof result.serviceIdentityId === 'string')) ||
        (result.principalType === 'service' && (typeof result.serviceIdentityId !== 'string' || result.serviceIdentityId !== subjectRef || typeof result.identityId === 'string'))) {
      throw new Error('DII State Authority subject-reference scope is invalid.');
    }
    return Object.freeze({
      status: 'active',
      tenantId: this.tenantId,
      subjectRef,
      ...(result.identityId ? { identityId: result.identityId } : {}),
      ...(result.serviceIdentityId ? { serviceIdentityId: result.serviceIdentityId } : {}),
    });
  }

  async healthCheck() {
    const result = await this.authority.healthCheck(this.tenantId);
    return result?.status === 'ready' && result.guarantees?.durableState === true &&
      result.guarantees?.strictTenantIsolation === true;
  }
}
