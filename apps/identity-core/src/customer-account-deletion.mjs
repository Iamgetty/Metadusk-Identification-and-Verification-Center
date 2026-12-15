import { customerIdentityId, customerIdentitySubject } from './customer-identity-provider.mjs';

const TOKEN = /^[A-Za-z0-9._~-]{40,128}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const fail = (message, code, status = 409) => Object.assign(new Error(message), { code, status });

function validTimestamp(value) {
  return typeof value === 'string' && value.length <= 64 &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
    Number.isFinite(Date.parse(value));
}

function validWebAuthnAssertion(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Object.prototype ||
      value.type !== 'public-key' || typeof value.id !== 'string' || value.id.length > 1024 ||
      typeof value.rawId !== 'string' || value.rawId !== value.id ||
      !value.response || typeof value.response !== 'object' || Array.isArray(value.response)) return false;
  const response = value.response;
  return ['clientDataJSON', 'authenticatorData', 'signature'].every(key =>
    typeof response[key] === 'string' && response[key].length > 0 && response[key].length <= 16384 &&
    /^[A-Za-z0-9_-]+$/.test(response[key]));
}

/**
 * Delegated account deletion adapter. The customer provider owns the lifecycle,
 * retention policy, credentials, MFA proof and session authority.
 */
export function createCustomerAccountDeletionServices({ provider, tenantId }) {
  if (!provider || typeof provider !== 'object' || typeof tenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('A valid customer account-deletion provider and tenant are required.');
  }
  const context = Object.freeze({ tenantId });

  return Object.freeze({
    capabilities: Object.freeze({
      request: typeof provider.requestAccountDeletion === 'function',
      cancelPendingDeletion: typeof provider.cancelPendingDeletion === 'function',
    }),
    async request(identityId, { requestId = null } = {}) {
      const subject = customerIdentitySubject(identityId, tenantId);
      if (!subject || (requestId !== null && !REQUEST_ID.test(requestId))) {
        throw fail('A valid customer identity and request identifier are required.', 'INVALID_ACCOUNT_DELETION_REQUEST', 400);
      }
      if (typeof provider.requestAccountDeletion !== 'function') {
        throw fail('Customer account deletion is not configured.', 'CAPABILITY_NOT_CONFIGURED', 501);
      }
      let result;
      try { result = await provider.requestAccountDeletion(subject, { requestId }, context); }
      catch { throw fail('Customer account deletion is unavailable.', 'CUSTOMER_ACCOUNT_DELETION_UNAVAILABLE', 503); }
      if (!result || result.status !== 'pending_deletion' || result.gracePeriodDays !== 30 ||
          !validTimestamp(result.requestedAt) || !validTimestamp(result.scheduledFor)) {
        throw fail('Customer provider returned invalid account-deletion metadata.', 'INVALID_ACCOUNT_DELETION_RESULT', 502);
      }
      const interval = Date.parse(result.scheduledFor) - Date.parse(result.requestedAt);
      if (interval < 30 * 24 * 60 * 60 * 1000 - 60_000 ||
          interval > 30 * 24 * 60 * 60 * 1000 + 60_000) {
        throw fail('Customer provider returned an invalid deletion grace period.', 'INVALID_ACCOUNT_DELETION_RESULT', 502);
      }
      return { status: 'pending_deletion', requestedAt: result.requestedAt,
        scheduledFor: result.scheduledFor, gracePeriodDays: 30 };
    },

    async cancelPendingDeletion(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          typeof input.email !== 'string' || input.email.length > 254 || !EMAIL.test(input.email) ||
          typeof input.password !== 'string' || input.password.length < 12 || input.password.length > 128 ||
          (input.requestId !== null && input.requestId !== undefined && !REQUEST_ID.test(input.requestId))) {
        throw fail('Valid account recovery details are required.', 'INVALID_DELETION_RECOVERY', 400);
      }
      const method = input.mfaMethod ?? 'totp';
      const proof = input.mfaResponse ?? input.mfaCode;
      const validProof = method === 'totp'
        ? typeof proof === 'string' && /^\d{6,8}$/.test(proof)
        : method === 'webauthn' && validWebAuthnAssertion(proof);
      if (!validProof) throw fail('A valid MFA recovery proof is required.', 'INVALID_DELETION_RECOVERY', 400);
      if (typeof provider.cancelPendingDeletion !== 'function') {
        throw fail('Customer account-deletion recovery is not configured.', 'CAPABILITY_NOT_CONFIGURED', 501);
      }
      let result;
      try {
        result = await provider.cancelPendingDeletion({
          email: input.email.trim().toLowerCase(),
          password: input.password,
          mfaMethod: method,
          mfaProof: proof,
          requestId: input.requestId ?? null,
        }, context);
      } catch {
        throw fail('The account recovery details are invalid.', 'INVALID_DELETION_RECOVERY', 401);
      }
      if (!result || result.cancelled !== true || typeof result.subject !== 'string' ||
          result.subject.length < 1 || result.subject.length > 256 ||
          typeof result.sessionToken !== 'string' || !TOKEN.test(result.sessionToken) ||
          !validTimestamp(result.expiresAt) || Date.parse(result.expiresAt) <= Date.now() ||
          !validTimestamp(result.authTime) || Date.parse(result.authTime) > Date.now() ||
          Date.now() - Date.parse(result.authTime) > 10 * 60 * 1000) {
        if (typeof result?.sessionToken === 'string' && TOKEN.test(result.sessionToken) &&
            typeof provider.revokeSession === 'function') {
          try { await provider.revokeSession(result.sessionToken, context); } catch {}
        }
        throw fail('The account recovery details are invalid.', 'INVALID_DELETION_RECOVERY', 401);
      }
      let identity = null;
      try { identity = await provider.getIdentity(result.subject, context); } catch {}
      if (!identity || identity.subject !== result.subject || identity.status !== 'active' ||
          identity.email !== undefined && identity.email !== null && (typeof identity.email !== 'string' || identity.email.length > 254) ||
          identity.displayName !== undefined && identity.displayName !== null && (typeof identity.displayName !== 'string' || identity.displayName.length > 100)) {
        if (typeof provider.revokeSession === 'function') {
          try { await provider.revokeSession(result.sessionToken, context); } catch {}
        }
        throw fail('The account recovery details are invalid.', 'INVALID_DELETION_RECOVERY', 401);
      }
      let identityId;
      try { identityId = customerIdentityId(tenantId, result.subject); }
      catch {
        if (typeof provider.revokeSession === 'function') { try { await provider.revokeSession(result.sessionToken, context); } catch {} }
        throw fail('The account recovery details are invalid.', 'INVALID_DELETION_RECOVERY', 401);
      }
      return {
        cancelled: true,
        identity: { id: identityId,
          email: typeof identity.email === 'string' ? identity.email : null,
          displayName: typeof identity.displayName === 'string' ? identity.displayName : null,
          status: 'active' },
        token: result.sessionToken,
        expiresAt: result.expiresAt,
        authTime: result.authTime,
      };
    },
  });
}

