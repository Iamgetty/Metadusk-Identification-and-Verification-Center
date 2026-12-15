import {
  CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION,
} from './customer-metadata-store.mjs';

/**
 * Adapts the external portable-credential authority to the durable OIDC state
 * interfaces used by DII's existing authorization-code provider and OIDC server.
 * All calls are tenant-bound; no process-local fallback is provided.
 */
export function createPortableCredentialOidcStateStore({ authority, tenantId }) {
  if (!authority || typeof authority !== 'object' ||
      typeof tenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('A portable credential authority and valid tenant are required.');
  }
  const required = [
    'createOAuthState', 'consumeOAuthState',
    'createAuthorizationCode', 'redeemAuthorizationCode',
    'recordIssuedToken', 'isTokenRevoked', 'revokeToken',
    'createOidcSession', 'getOidcSession', 'deleteOidcSession',
    'saveOidcIdentity', 'getOidcIdentity',
    'getConsent', 'saveConsent', 'revokeConsent', 'listConsents',
  ];
  const missing = required.filter(name => typeof authority[name] !== 'function');
  if (missing.length) {
    throw new TypeError('Portable credential authority lacks durable OIDC operations: ' + missing.join(', '));
  }
  // The configured tenant always wins over operation payloads. This prevents
  // accidental cross-tenant routing if a future adapter method forwards a
  // tenantId supplied by an untrusted caller.
  const call = (name, values = {}) => authority[name]({ ...values, tenantId });
  const oauthState = Object.freeze({
    contractVersion: CUSTOMER_OAUTH_STATE_STORE_CONTRACT_VERSION,
    getConsent: (identityId, clientId) => call('getConsent', { identityId, clientId }),
    saveConsent: (identityId, clientId, scopes) => call('saveConsent', { identityId, clientId, scopes }),
    revokeConsent: (identityId, clientId) => call('revokeConsent', { identityId, clientId }),
    listConsents: identityId => call('listConsents', { identityId }),
    createPending: (stateHash, value, expiresAt) => call('createOAuthState', {
      stateHash: Buffer.from(stateHash).toString('base64url'), value, expiresAt,
    }),
    consumePending: (stateHash, identityId) => call('consumeOAuthState', {
      stateHash: Buffer.from(stateHash).toString('base64url'), identityId,
    }),
    createAuthorizationCode: (codeHash, value) => call('createAuthorizationCode', {
      codeHash: Buffer.from(codeHash).toString('base64url'), value,
    }),
    redeemAuthorizationCode: (codeHash, clientId, redirectUri) => call('redeemAuthorizationCode', {
      codeHash: Buffer.from(codeHash).toString('base64url'), clientId, redirectUri,
    }),
    recordIssuedToken: (jti, identityId, clientId, expiresAt) => call('recordIssuedToken', {
      jti, identityId, clientId, expiresAt,
    }),
    isTokenRevoked: async jti => {
      const value = await call('isTokenRevoked', { jti });
      if (typeof value !== 'boolean') throw new TypeError('Authority token-revocation result must be boolean.');
      return value;
    },
    revokeToken: (jti, clientId, tokenUse, expiresAt) => call('revokeToken', {
      jti, clientId, tokenUse, expiresAt,
    }),
    saveOidcLoginState: (stateHash, value, expiresAt) => call('createOAuthState', {
      stateHash: Buffer.isBuffer(stateHash) ? stateHash.toString('base64url') : stateHash,
      // Reserve the discriminator for this adapter; callers cannot change the
      // namespace used by consumeOidcLoginState().
      value: { ...value, kind: 'oidc-login' }, expiresAt,
    }),
    consumeOidcLoginState: stateHash => call('consumeOAuthState', {
      stateHash: Buffer.isBuffer(stateHash) ? stateHash.toString('base64url') : stateHash,
      kind: 'oidc-login',
    }),
    saveOidcSession: (sessionHash, value, expiresAt) => call('createOidcSession', {
      sessionHash: Buffer.isBuffer(sessionHash) ? sessionHash.toString('base64url') : sessionHash,
      value, expiresAt,
    }),
    getOidcSession: sessionHash => call('getOidcSession', {
      sessionHash: Buffer.isBuffer(sessionHash) ? sessionHash.toString('base64url') : sessionHash,
    }),
    deleteOidcSession: sessionHash => call('deleteOidcSession', {
      sessionHash: Buffer.isBuffer(sessionHash) ? sessionHash.toString('base64url') : sessionHash,
    }),
    saveOidcIdentity: (subject, value) => call('saveOidcIdentity', { subject, value }),
    getOidcIdentity: subject => call('getOidcIdentity', { subject }),
  });
  return Object.freeze({
    contractVersion: '1.1.0',
    oauthState,
    healthCheck: async () => {
      if (typeof authority.healthCheck !== 'function') return false;
      return (await authority.healthCheck({ tenantId })) === true;
    },
    ...Object.fromEntries(Object.entries(oauthState).filter(([key]) => key !== 'contractVersion')),
    close: async () => {},
  });
}
