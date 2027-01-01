import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveIdentityProviderSelection } from '../scripts/identity-provider-selection.mjs';

test('DII is the default identity provider and requires no external provider configuration', () => {
  assert.deepEqual(resolveIdentityProviderSelection(), {
    identityProvider: 'dii',
    authority: 'dii',
    authenticationAuthority: 'mas',
    federationProvider: 'none',
    externalIdentityProviderRequired: false,
    externalProviderModuleRequired: false,
    requiredInputs: [],
  });
});

test('external OIDC is an explicit optional federation source, not an authority replacement', () => {
  assert.deepEqual(resolveIdentityProviderSelection({
    identityProvider: 'external_oidc',
    externalProviderModule: '/opt/customer/oidc-provider.mjs',
  }), {
    identityProvider: 'dii',
    authority: 'dii',
    authenticationAuthority: 'mas',
    federationProvider: 'external_oidc',
    externalIdentityProviderRequired: true,
    externalProviderModuleRequired: true,
    requiredInputs: ['external_oidc_provider_module'],
  });
});

test('external provider configuration is rejected when DII is selected', () => {
  assert.throws(() => resolveIdentityProviderSelection({
    identityProvider: 'dii', externalProviderModule: '/opt/customer/oidc-provider.mjs',
  }), /Do not configure an external provider/);
});

test('external OIDC requires its adapter only when explicitly selected', () => {
  assert.throws(() => resolveIdentityProviderSelection({ identityProvider: 'external_oidc' }), /required only when external_oidc is selected/);
});

test('unknown identity provider choices fail closed', () => {
  assert.throws(() => resolveIdentityProviderSelection({ identityProvider: 'customer_database' }), /Choose DII or an optional external OIDC/);
});
