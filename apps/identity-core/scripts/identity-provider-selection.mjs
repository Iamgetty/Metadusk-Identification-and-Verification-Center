const IDENTITY_PROVIDER_CHOICES = new Set(['dii', 'external_oidc']);

export function resolveIdentityProviderSelection({ identityProvider = 'dii', externalProviderModule = '' } = {}) {
  if (!IDENTITY_PROVIDER_CHOICES.has(identityProvider)) {
    throw new Error('Choose DII or an optional external OIDC identity provider.');
  }
  if (identityProvider === 'dii') {
    if (externalProviderModule) throw new Error('Do not configure an external provider when DII is selected as the identity provider.');
    return Object.freeze({
      identityProvider: 'dii',
      authority: 'dii',
      authenticationAuthority: 'mas',
      federationProvider: 'none',
      externalIdentityProviderRequired: false,
      externalProviderModuleRequired: false,
      requiredInputs: Object.freeze([]),
    });
  }
  if (typeof externalProviderModule !== 'string' || !externalProviderModule.trim()) {
    throw new Error('An external OIDC provider module is required only when external_oidc is selected.');
  }
  return Object.freeze({
    identityProvider: 'external_oidc',
    authority: 'dii',
    authenticationAuthority: 'mas',
    federationProvider: 'external_oidc',
    externalIdentityProviderRequired: true,
    externalProviderModuleRequired: true,
    requiredInputs: Object.freeze(['external_oidc_provider_module']),
  });
}
