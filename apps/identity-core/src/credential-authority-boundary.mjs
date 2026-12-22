export function resolveCredentialAuthorityBoundary({ profile, masRegistrationRuntime }) {
  const firstPartyProduction = profile === 'first-party-production';
  if (firstPartyProduction && !masRegistrationRuntime) {
    throw Object.assign(
      new Error('First-party production requires the authenticated MAS registration runtime; legacy DII credential flows remain disabled.'),
      { code: 'DII_MAS_REGISTRATION_RUNTIME_REQUIRED' },
    );
  }
  return Object.freeze({
    disableLegacyPasswordFlows: firstPartyProduction,
    disableLegacyTokenFlows: firstPartyProduction,
  });
}
