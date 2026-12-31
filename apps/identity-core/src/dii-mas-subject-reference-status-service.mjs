const STATUSES = new Set(['active', 'disabled', 'not_found', 'ambiguous']);

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) {
    throw new TypeError(field + ' must be a bounded, non-empty canonical string.');
  }
}
function exactObject(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !keys.includes(key))) {
    throw new TypeError(field + ' has an invalid shape.');
  }
}

/**
 * Credential-free status lookup for an immutable DII subject reference.
 * The injected registry is the DII State Authority adapter; MAS credentials,
 * password verifiers and authentication state are never read or written here.
 */
export class DiiMasSubjectReferenceStatusService {
  constructor({ subjectReferenceRegistry } = {}) {
    if (!subjectReferenceRegistry || typeof subjectReferenceRegistry.resolve !== 'function' ||
        typeof subjectReferenceRegistry.healthCheck !== 'function') {
      throw new TypeError('A health-checked DII subject-reference registry is required.');
    }
    this.subjectReferenceRegistry = subjectReferenceRegistry;
  }

  async healthCheck() {
    try {
      const result = await this.subjectReferenceRegistry.healthCheck();
      return result === true || result?.status === 'ready';
    } catch { return false; }
  }

  async resolveSubjectReference({ trustedCaller, request } = {}) {
    if (!trustedCaller || typeof trustedCaller.assertOperationAllowed !== 'function') {
      throw Object.assign(new Error('Authenticated MAS service caller is required.'), {
        code: 'DII_SERVICE_AUTH_REQUIRED',
      });
    }
    exactObject(request, ['contractVersion', 'tenantId', 'subjectRef', 'clientId'],
      'DII subject-reference status request');
    if (request.contractVersion !== '0.1') {
      throw Object.assign(new TypeError('DII subject-reference status contract is unsupported.'), {
        code: 'INVALID_DII_SUBJECT_REFERENCE_STATUS_REQUEST',
        status: 400,
      });
    }
    required(request.tenantId, 'tenantId', 256);
    required(request.subjectRef, 'subjectRef', 256);
    required(request.clientId, 'clientId', 512);

    await trustedCaller.assertOperationAllowed('dii.identity.resolve_subject_reference', Object.freeze({
      tenantId: request.tenantId,
      subjectRef: request.subjectRef,
      clientId: request.clientId,
    }));

    let result;
    try {
      result = await this.subjectReferenceRegistry.resolve(Object.freeze({
        tenantId: request.tenantId,
        subjectRef: request.subjectRef,
      }));
    } catch {
      throw Object.assign(new Error('DII subject-reference authority is unavailable.'), {
        code: 'DII_SUBJECT_REFERENCE_STATUS_UNAVAILABLE',
      });
    }
    if (!result || typeof result !== 'object' || Array.isArray(result) ||
        !STATUSES.has(result.status)) {
      throw new Error('DII subject-reference authority returned an invalid result.');
    }
    if (result.status === 'active') {
      if (result.tenantId !== request.tenantId || result.subjectRef !== request.subjectRef) {
        throw new Error('DII subject-reference authority scope mismatch.');
      }
      return Object.freeze({
        contractVersion: '0.1',
        tenantId: request.tenantId,
        clientId: request.clientId,
        status: 'active',
        subjectRef: request.subjectRef,
      });
    }
    if (Object.hasOwn(result, 'subjectRef')) {
      throw new Error('Inactive DII subject-reference status must not disclose a subject reference.');
    }
    return Object.freeze({
      contractVersion: '0.1',
      tenantId: request.tenantId,
      clientId: request.clientId,
      status: result.status,
    });
  }
}
