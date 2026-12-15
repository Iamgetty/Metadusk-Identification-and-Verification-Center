import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createPortableCredentialOidcStateStore } from '../src/portable-credential-oidc-state-store.mjs';

const tenantId = 'mdi-conformance-portable-oidc';
function authorityFixture() {
  const calls = [];
  const names = [
    'createOAuthState', 'consumeOAuthState', 'createAuthorizationCode',
    'redeemAuthorizationCode', 'recordIssuedToken', 'isTokenRevoked',
    'revokeToken', 'getConsent', 'saveConsent', 'revokeConsent',
    'listConsents', 'createOidcSession', 'getOidcSession',
    'deleteOidcSession', 'saveOidcIdentity', 'getOidcIdentity',
  ];
  const authority = Object.fromEntries(names.map(name => [name, async input => {
    calls.push({ name, input });
    if (name === 'isTokenRevoked') return false;
    if (name === 'consumeOAuthState') return { identityId: 'mdi_ext_test' };
    if (name === 'getOidcSession') return { tenantId };
    if (name === 'getOidcIdentity') return { subject: input.subject };
    return true;
  }]));
  authority.healthCheck = async input => {
    calls.push({ name: 'healthCheck', input });
    return true;
  };
  return { authority, calls };
}

test('portable authority OIDC state adapter tenant-binds every request', async () => {
  const { authority, calls } = authorityFixture();
  const store = createPortableCredentialOidcStateStore({ authority, tenantId });
  assert.equal(await store.healthCheck(), true);
  await store.saveConsent('identity-1', 'client-1', ['openid']);
  assert.equal(await store.isTokenRevoked('jti-1'), false);
  assert.equal(calls.every(call => call.name === 'healthCheck' || call.input.tenantId === tenantId), true);
});

test('portable authority OIDC state adapter hashes and consumes login state through authority', async () => {
  const { authority, calls } = authorityFixture();
  const store = createPortableCredentialOidcStateStore({ authority, tenantId });
  const state = Buffer.from('synthetic-state-hash');
  await store.saveOidcLoginState(state, {
    nonce: 'nonce-1', redirectUri: 'https://client.example/cb', kind: 'attacker-controlled',
  }, 1893456000);
  const saved = calls.find(call => call.name === 'createOAuthState');
  assert.equal(saved.input.stateHash, state.toString('base64url'));
  assert.equal(saved.input.value.kind, 'oidc-login');
  const consumed = await store.consumeOidcLoginState(state);
  assert.equal(consumed.identityId, 'mdi_ext_test');
  assert.equal(calls.find(call => call.name === 'consumeOAuthState').input.kind, 'oidc-login');
});

test('portable authority OIDC state adapter preserves hashed session keys', async () => {
  const { authority, calls } = authorityFixture();
  const store = createPortableCredentialOidcStateStore({ authority, tenantId });
  const sessionHash = createHash('sha256').update('opaque-session').digest();
  await store.saveOidcSession(sessionHash, { tenantId, expiresAt: 1893456000000 }, 1893456000);
  await store.getOidcSession(sessionHash);
  const saved = calls.find(call => call.name === 'createOidcSession');
  const read = calls.find(call => call.name === 'getOidcSession');
  assert.equal(saved.input.sessionHash, sessionHash.toString('base64url'));
  assert.equal(read.input.sessionHash, sessionHash.toString('base64url'));
});

test('portable authority OIDC state adapter refuses incomplete authority contracts', () => {
  assert.throws(() => createPortableCredentialOidcStateStore({
    authority: { healthCheck: async () => true },
    tenantId,
  }), /lacks durable OIDC operations/);
});
