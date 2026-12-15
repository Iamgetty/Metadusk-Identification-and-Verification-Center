import { OAuthAuthorizationServer } from './oauth-server.mjs';
import { OpenIdConnectServer } from './oidc-server.mjs';

/**
 * Compose DII's own OAuth 2.0 / OpenID Connect issuer.
 *
 * This is the native identity-provider surface. It authenticates and issues
 * tokens for the identity authority supplied by the selected DII authority
 * profile. It deliberately has no dependency on a social-login or external
 * enterprise IdP connector; those are separate, optional login/federation
 * integrations.
 */
export function createNativeIdentityProvider({
  applicationRegistry,
  serviceIdentityRegistry,
  identityService,
  signingKeys,
  issuer,
  audiences,
  revocationStore,
  oidcStateStore,
  now,
  requireDurableState = false,
} = {}) {
  if (!applicationRegistry || !identityService || !signingKeys) {
    throw new TypeError('DII native identity provider requires its own application registry, identity service and signing keys.');
  }
  if (!serviceIdentityRegistry) {
    throw new TypeError('DII native identity provider requires a service-identity registry.');
  }
  if (typeof issuer !== 'string' || !issuer.trim()) {
    throw new TypeError('DII native identity provider requires its canonical issuer URL.');
  }

  if (requireDurableState) {
    const stateOperations = [
      'getConsent', 'saveConsent', 'createPending', 'consumePending',
      'createAuthorizationCode', 'getAuthorizationCodeChallenge', 'redeemAuthorizationCode',
      'createRefreshToken', 'rotateRefreshToken', 'revokeRefreshToken',
      'recordIssuedToken', 'isTokenRevoked', 'revokeToken', 'listConsents', 'revokeConsent',
    ];
    const missingState = stateOperations.filter(name => typeof oidcStateStore?.[name] !== 'function');
    if (missingState.length) {
      throw new TypeError('DII production identity provider requires durable OIDC state operations: ' + missingState.join(', '));
    }
    const revocationOperations = ['isTokenRevoked', 'revokeToken'];
    const missingRevocation = revocationOperations.filter(name => typeof revocationStore?.[name] !== 'function');
    if (missingRevocation.length) {
      throw new TypeError('DII production identity provider requires durable OAuth token revocation operations: ' + missingRevocation.join(', '));
    }
  }

  const shared = {
    applicationRegistry,
    identityService,
    signingKeys,
    issuer,
    ...(now ? { now } : {}),
  };
  const oauthServer = new OAuthAuthorizationServer({
    ...shared,
    serviceIdentityRegistry,
    audiences,
    revocationStore,
  });
  const oidcServer = new OpenIdConnectServer({
    ...shared,
    stateStore: oidcStateStore,
  });

  return Object.freeze({
    authority: 'dii-native',
    issuer: new URL(issuer).href.replace(/\/$/, ''),
    oauthServer,
    oidcServer,
    jwks: () => signingKeys.jwks(),
    metadata: () => oidcServer.metadata(),
    healthCheck: async () => {
      if (typeof signingKeys.healthCheck === 'function') {
        return (await signingKeys.healthCheck()) === true;
      }
      return true;
    },
  });
}
