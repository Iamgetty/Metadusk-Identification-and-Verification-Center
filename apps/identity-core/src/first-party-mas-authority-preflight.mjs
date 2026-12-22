export function requireFirstPartyMasAuthority(authorityId) {
  if (typeof authorityId !== 'string' || authorityId.length < 1 ||
      authorityId.length > 128 || authorityId.trim() !== authorityId) {
    throw Object.assign(
      new Error('First-party production requires an explicit canonical IDENTITY_MAS_AUTHORITY_ID; refusing an unscoped MAS subject or replay registry.'),
      { code: 'DII_MAS_AUTHORITY_ID_REQUIRED' },
    );
  }
  return authorityId;
}
