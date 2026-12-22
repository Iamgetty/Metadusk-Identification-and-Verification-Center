const PRINCIPAL_TYPES = new Set(['person', 'organisation', 'service']);
const STATUSES = new Set(['active', 'disabled', 'not_found', 'ambiguous']);

function required(value, field, max = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max ||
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
 * Credential-free DII subject-resolution application boundary.
 *
 * This service deliberately has no HTTP path, transport, storage or fallback.
 * The injected repository must resolve the DII-issued principal reference
 * against the selected identity authority and current tenant/client binding.
 */
export class DiiMasSubjectResolutionService {
  constructor({ subjectRepository } = {}) {
    if (!subjectRepository || typeof subjectRepository.resolvePrincipalReference !== 'function') {
      throw new TypeError('A qualified DII principal-reference repository is required.');
    }
    this.subjectRepository = subjectRepository;
  }

  async healthCheck() {
    if (typeof this.subjectRepository.healthCheck !== 'function') return false;
    try {
      const result = await this.subjectRepository.healthCheck();
      return result === true || result?.status === 'ready';
    } catch { return false; }
  }

  async resolveSubject({ trustedCaller, request } = {}) {
    if (!trustedCaller || typeof trustedCaller.assertOperationAllowed !== 'function') {
      throw Object.assign(new Error('Authenticated MAS service caller is required.'), {
        code: 'DII_SERVICE_AUTH_REQUIRED',
      });
    }
    exactObject(request, [
      'contractVersion', 'tenantId', 'principalType', 'principalRef', 'clientId',
    ], 'DII subject-resolution request');
    if (request.contractVersion !== '0.1' || !PRINCIPAL_TYPES.has(request.principalType)) {
      throw Object.assign(new TypeError('DII subject-resolution contract is unsupported.'), {
        code: 'INVALID_DII_SUBJECT_RESOLUTION_REQUEST',
        status: 400,
      });
    }
    required(request.tenantId, 'tenantId', 256);
    required(request.principalRef, 'principalRef');
    required(request.clientId, 'clientId');

    // Authorize only after validating the exact tuple; never ask the channel
    // to authorize an unscoped operation or trust values outside this request.
    await trustedCaller.assertOperationAllowed('dii.identity.resolve', Object.freeze({
      tenantId: request.tenantId,
      principalType: request.principalType,
      principalRef: request.principalRef,
      clientId: request.clientId,
    }));

    let result;
    try {
      result = await this.subjectRepository.resolvePrincipalReference(Object.freeze({
        tenantId: request.tenantId,
        principalType: request.principalType,
        principalRef: request.principalRef,
        clientId: request.clientId,
      }));
    } catch {
      throw Object.assign(new Error('DII subject authority is unavailable.'), {
        code: 'DII_SUBJECT_RESOLUTION_UNAVAILABLE',
      });
    }

    exactObject(result, [
      'tenantId', 'principalType', 'principalRef', 'clientId', 'status', 'subjectRef',
    ], 'DII principal-reference repository result');
    if (result.tenantId !== request.tenantId ||
        result.principalType !== request.principalType ||
        result.principalRef !== request.principalRef ||
        result.clientId !== request.clientId ||
        !STATUSES.has(result.status)) {
      throw new Error('DII principal-reference repository scope or status mismatch.');
    }

    if (result.status === 'active') {
      required(result.subjectRef, 'subjectRef');
      return Object.freeze({
        contractVersion: '0.1',
        tenantId: request.tenantId,
        status: 'active',
        subjectRef: result.subjectRef,
      });
    }
    if (Object.hasOwn(result, 'subjectRef')) {
      throw new Error('A non-active DII principal must not disclose a subject reference.');
    }
    return Object.freeze({
      contractVersion: '0.1',
      tenantId: request.tenantId,
      status: result.status,
    });
  }
}
