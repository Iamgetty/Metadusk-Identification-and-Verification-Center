import { assertValidIdentityRegistrationRequest } from './dii-mas-contract.mjs';
import { normalizeDiiMasRegistrationIdentity } from './dii-mas-registration-canonicalization.mjs';

const SUCCESS_STATUSES = new Set(['created', 'already_processed']);
const TERMINAL_STATUSES = new Set(['conflict', 'rejected']);

function exactObject(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key))) {
    throw new TypeError(field + ' is invalid.');
  }
}

function requiredString(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max ||
      value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
}

function safeRepositoryResult(result, request) {
  exactObject(result, [
    'tenantId', 'clientId', 'registrationRequestRef', 'status',
    'principalRef', 'subjectRef',
  ], 'DII registration repository result');
  if (result.tenantId !== request.tenantId ||
      result.clientId !== request.clientId ||
      result.registrationRequestRef !== request.registrationRequestRef) {
    throw new Error('DII registration repository scope mismatch.');
  }
  if (SUCCESS_STATUSES.has(result.status)) {
    requiredString(result.principalRef, 'principalRef');
    requiredString(result.subjectRef, 'subjectRef');
    return Object.freeze({
      contractVersion: '0.1',
      tenantId: request.tenantId,
      clientId: request.clientId,
      registrationRequestRef: request.registrationRequestRef,
      status: result.status,
      principalRef: result.principalRef,
      subjectRef: result.subjectRef,
    });
  }
  if (TERMINAL_STATUSES.has(result.status) &&
      result.principalRef === undefined && result.subjectRef === undefined) {
    return Object.freeze({
      contractVersion: '0.1',
      tenantId: request.tenantId,
      clientId: request.clientId,
      registrationRequestRef: request.registrationRequestRef,
      status: result.status,
    });
  }
  throw new Error('DII registration repository result is invalid.');
}

/**
 * Credential-free DII registrar application boundary.
 *
 * trustedCaller must be created by an authenticated service-channel adapter;
 * it is not request-body data. The repository must provide one atomic,
 * durable create-or-recover operation for tenant + client + request reference,
 * normalized identity content, and the corresponding identity/audit state.
 * No in-memory or alternate-store fallback is supplied here.
 */
export class DiiMasRegistrationService {
  constructor({ registrationRepository }) {
    if (!registrationRepository ||
        typeof registrationRepository.registerOrRecover !== 'function') {
      throw new TypeError('A durable DII registration repository is required.');
    }
    this.registrationRepository = registrationRepository;
  }

  async consumeServiceNonce({ scope, keyId, nonce, expiresAt, correlationId } = {}) {
    if (typeof this.registrationRepository.consumeServiceNonce !== 'function') {
      throw new Error('DII registration authority does not provide durable service-nonce consumption.');
    }
    if (!['dii.mas.registration', 'dii.mas.subject-resolution', 'dii.mas.subject-reference-status'].includes(scope) || typeof keyId !== 'string' ||
        typeof nonce !== 'string' || typeof correlationId !== 'string' ||
        !Number.isSafeInteger(expiresAt)) {
      throw new TypeError('DII service-nonce command is invalid.');
    }
    const consumed = await this.registrationRepository.consumeServiceNonce({
      scope, keyId, nonce, expiresAt, correlationId,
    });
    return consumed === true;
  }

  async registerIdentity({ trustedCaller, request } = {}) {
    if (!trustedCaller || typeof trustedCaller.assertOperationAllowed !== 'function') {
      const error = new Error('Authenticated DII service caller is required.');
      error.code = 'DII_SERVICE_AUTH_REQUIRED';
      throw error;
    }

    let normalizedRequest;
    let identity;
    try {
      if (!request || typeof request !== 'object' || Array.isArray(request)) {
        throw new TypeError('DII registration request is invalid.');
      }
      identity = normalizeDiiMasRegistrationIdentity(request.identity);
      // v0.1's wire schema validates normalized email. Apply the approved v0.2
      // compatibility normalization first, then validate the normalized message.
      normalizedRequest = { ...request, identity };
      assertValidIdentityRegistrationRequest(normalizedRequest);
    } catch (error) {
      if (error instanceof TypeError) {
        error.code = 'INVALID_DII_REGISTRATION_REQUEST';
        error.status = 400;
      }
      throw error;
    }
    const repositoryInput = Object.freeze({
      tenantId: normalizedRequest.tenantId,
      clientId: normalizedRequest.clientId,
      registrationRequestRef: normalizedRequest.registrationRequestRef,
      principalType: normalizedRequest.principalType,
      identity,
    });

    // Authorize only after schema validation, against the exact tenant/client
    // and principal type; never authorize an unscoped registration request.
    await trustedCaller.assertOperationAllowed('dii.identity.register', Object.freeze({
      tenantId: normalizedRequest.tenantId,
      clientId: normalizedRequest.clientId,
      principalType: normalizedRequest.principalType,
    }));

    let result;
    try {
      result = await this.registrationRepository.registerOrRecover(repositoryInput);
    } catch {
      const error = new Error('DII registration authority is unavailable.');
      error.code = 'DII_REGISTRATION_UNAVAILABLE';
      throw error;
    }
    return safeRepositoryResult(result, repositoryInput);
  }
}
