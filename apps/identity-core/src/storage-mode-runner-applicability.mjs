/**
 * Central profile applicability rules for DII synthetic conformance runners.
 * Keep orchestration and process-launch boundaries aligned.
 */
export function runnerSupportsDiiProfile(runnerId, storageMode, identityAuthority) {
  if (runnerId === 'oidc-provider') return storageMode === 'customer-owned';
  if (runnerId === 'delegated-registration-lifecycle') {
    return storageMode === 'customer-owned' && identityAuthority === 'delegated';
  }
  if (runnerId === 'portable-identity') {
    return storageMode === 'dii-state-authority' && identityAuthority === 'first-party';
  }
  return true;
}
