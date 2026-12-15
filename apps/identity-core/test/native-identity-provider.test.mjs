import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createNativeIdentityProvider } from '../src/native-identity-provider.mjs';
import { InMemoryApplicationRegistry } from '../src/application-registry.mjs';
import { InMemoryServiceIdentityRegistry } from '../src/service-identity-registry.mjs';
import { Ed25519SigningKeyStore } from '../src/oauth-signing-keys.mjs';

const issuer = 'https://identity.metadusk.example';
const redirectUri = 'https://client.example/callback';

test('DII native IdP issues OIDC tokens without an external login provider', async () => {
  const identity = {
    id: 'mdi_native_test_identity',
    email: 'native-idp@example.test',
    displayName: 'Native DII Identity',
    status: 'active',
  };
  const identityService = { getById: async id => id === identity.id ? identity : null };
  const applicationRegistry = new InMemoryApplicationRegistry();
  const serviceIdentityRegistry = new InMemoryServiceIdentityRegistry();
  const signingKeys = new Ed25519SigningKeyStore();
  const nativeIdp = createNativeIdentityProvider({
    applicationRegistry,
    serviceIdentityRegistry,
    identityService,
    signingKeys,
    issuer,
    audiences: ['https://api.metadusk.example'],
  });

  assert.equal(nativeIdp.authority, 'dii-native');
  assert.equal(nativeIdp.metadata().issuer, issuer);
  assert.deepEqual(nativeIdp.metadata().grant_types_supported, ['authorization_code', 'refresh_token']);
  assert.equal(nativeIdp.jwks().keys.length, 1);

  const { application } = await applicationRegistry.create({
    ownerIdentityId: identity.id,
    name: 'Native OIDC Client',
    type: 'public',
    redirectUris: [redirectUri],
    scopes: [],
  });
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const authTime = new Date().toISOString();
  const authorization = await nativeIdp.oidcServer.beginAuthorization({
    identityId: identity.id,
    authTime,
    clientId: application.clientId,
    redirectUri,
    scope: 'openid profile email',
    state: randomBytes(24).toString('base64url'),
    nonce: randomBytes(24).toString('base64url'),
    codeChallenge: challenge,
  });

  assert.equal(authorization.consent_required, true);
  const consent = await nativeIdp.oidcServer.completeConsent({
    identityId: identity.id,
    consentRequestId: authorization.consent_request_id,
    decision: 'approve',
  });
  const code = new URL(consent.redirect_url).searchParams.get('code');
  assert.equal(typeof code, 'string');

  const tokens = await nativeIdp.oidcServer.exchangeCode({
    code,
    clientId: application.clientId,
    redirectUri,
    codeVerifier: verifier,
  });
  assert.equal(tokens.token_type, 'Bearer');
  assert.equal(typeof tokens.access_token, 'string');
  assert.equal(typeof tokens.id_token, 'string');

  const userInfo = await nativeIdp.oidcServer.userInfo(tokens.access_token);
  assert.equal(userInfo.sub, identity.id);
  assert.equal(userInfo.email, identity.email);
  assert.equal(userInfo.name, identity.displayName);
});

test('DII native IdP rejects missing native identity dependencies, not missing external IdP configuration', () => {
  assert.throws(() => createNativeIdentityProvider({
    applicationRegistry: new InMemoryApplicationRegistry(),
    identityService: { getById: async () => null },
    signingKeys: new Ed25519SigningKeyStore(),
    issuer,
    audiences: ['https://api.metadusk.example'],
  }), /service-identity registry/);
});


test('production native IdP refuses process-local OAuth state and revocation fallbacks', () => {
  const dependencies = {
    applicationRegistry: new InMemoryApplicationRegistry(),
    serviceIdentityRegistry: new InMemoryServiceIdentityRegistry(),
    identityService: { getById: async () => null },
    signingKeys: new Ed25519SigningKeyStore(),
    issuer,
    audiences: ['https://api.metadusk.example'],
    requireDurableState: true,
  };

  assert.throws(
    () => createNativeIdentityProvider(dependencies),
    /durable OIDC state operations/,
  );

  const operations = [
    'getConsent', 'saveConsent', 'createPending', 'consumePending',
    'createAuthorizationCode', 'getAuthorizationCodeChallenge', 'redeemAuthorizationCode',
    'createRefreshToken', 'rotateRefreshToken', 'revokeRefreshToken',
    'recordIssuedToken', 'isTokenRevoked', 'revokeToken', 'listConsents', 'revokeConsent',
  ];
  const oidcStateStore = Object.fromEntries(operations.map(name => [name, async () => null]));
  const revocationStore = {
    async isTokenRevoked() { return false; },
    async revokeToken() { return true; },
  };

  assert.throws(
    () => createNativeIdentityProvider({ ...dependencies, oidcStateStore }),
    /durable OAuth token revocation operations/,
  );

  const incompleteStateStore = { ...oidcStateStore };
  delete incompleteStateStore.revokeConsent;
  assert.throws(
    () => createNativeIdentityProvider({
      ...dependencies,
      oidcStateStore: incompleteStateStore,
      revocationStore,
    }),
    /durable OIDC state operations: revokeConsent/,
  );

  const incompleteRevocationStore = { isTokenRevoked: async () => false };
  assert.throws(
    () => createNativeIdentityProvider({
      ...dependencies,
      oidcStateStore,
      revocationStore: incompleteRevocationStore,
    }),
    /durable OAuth token revocation operations: revokeToken/,
  );

  const provider = createNativeIdentityProvider({
    ...dependencies,
    oidcStateStore,
    revocationStore,
  });
  assert.equal(provider.authority, 'dii-native');
  assert.equal(typeof provider.oidcServer.exchangeCode, 'function');
});
