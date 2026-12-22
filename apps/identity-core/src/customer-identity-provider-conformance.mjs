import { randomUUID } from 'node:crypto';
import {
  createCustomerIdentityServices,
  validateCustomerIdentityProvider,
  customerIdentityId,
  CUSTOMER_IDENTITY_PROVIDER_CONTRACT_VERSION,
} from './customer-identity-provider.mjs';

/**
 * Runs integration checks against a dedicated synthetic customer identity.
 * The provider must be configured for an isolated test tenant; never pass a
 * production identity or customer credentials. Profile updates are restored.
 * Reports contain test IDs and outcomes only, never tenant IDs, credentials,
 * session tokens, identity claims or provider exception messages.
 */
export async function runCustomerIdentityProviderConformance({
  provider,
  tenantId,
  credentials,
  invalidCredentials,
  expectedSubject,
  allowTestWrites = false,
  requireHealthCheck = false,
}) {
  const runId = randomUUID();
  const checks = [];
  let services;
  let sessionToken;
  let identityId;

  const record = (name, passed, detail) => {
    checks.push(Object.freeze({ id: name, passed: passed === true, detail }));
    return passed === true;
  };
  const report = () => Object.freeze({
    runId,
    contractVersion: CUSTOMER_IDENTITY_PROVIDER_CONTRACT_VERSION,
    passed: checks.length > 0 && checks.every(check => check.passed),
    checks: Object.freeze([...checks]),
  });

  if (allowTestWrites !== true ||
      typeof tenantId !== 'string' || !tenantId.startsWith('mdi-conformance-') ||
      typeof expectedSubject !== 'string' || !/^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/.test(expectedSubject)) {
    record('isolated-test-write-authorization', false,
      'Explicit write authorization, a reserved conformance tenant and a synthetic subject are required.');
    return report();
  }
  record('isolated-test-write-authorization', true,
    'Explicit write authorization and reserved synthetic test identifiers were verified.');

  try {
    validateCustomerIdentityProvider(provider);
    services = createCustomerIdentityServices({ provider, tenantId });
    identityId = customerIdentityId(tenantId, expectedSubject);
    record('provider-contract', true, 'Exact provider contract version and required operations verified.');
  } catch {
    record('provider-contract', false, 'The provider, tenant or expected test identity does not satisfy the required contract.');
    return report();
  }

  if (typeof provider.healthCheck === 'function') {
    try {
      record('provider-health', (await provider.healthCheck({ tenantId })) === true,
        'The provider health check must return exactly true.');
    } catch {
      record('provider-health', false, 'The provider health check failed.');
    }
  } else {
    record('provider-health', !requireHealthCheck,
      requireHealthCheck ? 'A health check is required but not implemented.' : 'Optional health check is not implemented.');
  }

  try {
    await services.identityService.register({
      email: 'registration-boundary@conformance.example.test',
      displayName: 'Delegation Boundary',
      password: 'Synthetic-Only-Password-123!',
    });
    record('identity-registration-delegation', false,
      'The delegated identity adapter unexpectedly accepted customer account registration.');
  } catch (error) {
    record('identity-registration-delegation',
      error?.code === 'IDENTITY_REGISTRATION_DELEGATED' && error?.status === 409,
      'Registration is explicitly delegated to the customer application; DII does not create a shadow customer account.');
  }

  try {
    const login = await services.authenticationService.login(credentials, { purpose: 'provider-conformance' });
    sessionToken = login.token;
    record('credential-authentication', Boolean(sessionToken) && login.identity.id === identityId,
      'The dedicated synthetic identity authenticated and resolved to its tenant-scoped subject.');
  } catch {
    record('credential-authentication', false, 'The dedicated synthetic identity could not authenticate.');
  }

  if (invalidCredentials && typeof invalidCredentials === 'object') {
    try {
      let unexpectedLogin = null;
      try {
        unexpectedLogin = await services.authenticationService.login(invalidCredentials, { purpose: 'provider-conformance-invalid-credentials' });
      } catch (error) {
        record('invalid-credential-rejection', error?.code === 'INVALID_CREDENTIALS',
          'Invalid test credentials must be rejected as an authentication failure, not a provider outage.');
      }
      if (unexpectedLogin?.token) {
        try { await services.authenticationService.logout(unexpectedLogin.token, { purpose: 'provider-conformance-cleanup' }); } catch {}
        record('invalid-credential-rejection', false, 'The provider accepted invalid test credentials; the unexpected session was revoked.');
      } else if (!checks.some(check => check.id === 'invalid-credential-rejection')) {
        record('invalid-credential-rejection', false, 'Invalid credential rejection was not confirmed.');
      }
    } catch {
      record('invalid-credential-rejection', false, 'Invalid credential behavior could not be verified.');
    }
  } else {
    record('invalid-credential-rejection', false, 'An explicit invalid-credentials fixture is required.');
  }

  if (!sessionToken) {
    for (const name of [
      'session-verification', 'session-tenant-isolation', 'identity-lookup', 'tenant-isolation',
      'invalid-session-rejection', 'profile-update-and-restore',
      'session-revocation', 'revocation-enforcement',
    ]) record(name, false, 'Skipped because test authentication did not produce a valid session.');
    return report();
  }

  try {
    const authenticated = await services.authenticationService.authenticate(sessionToken, { purpose: 'provider-conformance' });
    record('session-verification', Boolean(authenticated) && authenticated.identity.id === identityId,
      'The customer provider verifies the issued session and preserves its tenant-scoped subject.');
  } catch {
    record('session-verification', false, 'The customer provider could not verify the issued session.');
  }

  try {
    const foreignTenant = 'mdi-conformance-session-isolation-' + randomUUID();
    const crossTenantSession = await provider.verifySession(sessionToken, Object.freeze({ tenantId: foreignTenant }));
    record('session-tenant-isolation', crossTenantSession === null,
      'A session issued in the test tenant is rejected when verified under a different tenant context.');
  } catch {
    record('session-tenant-isolation', false, 'Cross-tenant session verification could not be verified.');
  }

  let identity;
  try {
    identity = await services.identityService.getById(identityId);
    record('identity-lookup', Boolean(identity) && identity.status === 'active',
      'The expected synthetic identity is retrievable and active.');
  } catch {
    record('identity-lookup', false, 'The customer provider could not return the expected synthetic identity.');
  }

  try {
    // Exercise the provider's own tenant boundary directly. Calling the adapter
    // with an ID encoded for another tenant would only test local ID parsing and
    // could report a false pass even if the provider ignored tenant context.
    const foreignTenant = 'mdi-conformance-isolation-' + randomUUID();
    const foreignContext = Object.freeze({ tenantId: foreignTenant });
    const crossTenant = await provider.getIdentity(expectedSubject, foreignContext);
    record('tenant-isolation', crossTenant === null,
      'The provider itself denies access to the synthetic subject from a different tenant context.');
  } catch {
    record('tenant-isolation', false, 'Cross-tenant provider isolation could not be verified.');
  }

  try {
    const invalidSession = 'mdi-invalid-conformance-session'.padEnd(48, 'x');
    const result = await services.authenticationService.authenticate(invalidSession, { purpose: 'provider-conformance' });
    record('invalid-session-rejection', result === null,
      'Unknown or invalid customer sessions are rejected.');
  } catch {
    record('invalid-session-rejection', false, 'The provider did not safely reject an invalid session.');
  }

  if (identity && typeof identity.displayName === 'string') {
    const originalDisplayName = identity.displayName;
    const probeDisplayName = 'mdi-conformance-' + runId.slice(0, 12);
    let restored = false;
    try {
      const updated = await services.identityService.updateProfile(identityId, { displayName: probeDisplayName });
      const observed = await services.identityService.getById(identityId);
      const changed = Boolean(updated) && updated.displayName === probeDisplayName &&
        Boolean(observed) && observed.displayName === probeDisplayName;
      const restore = await services.identityService.updateProfile(identityId, { displayName: originalDisplayName });
      const afterRestore = await services.identityService.getById(identityId);
      restored = Boolean(restore) && Boolean(afterRestore) && afterRestore.displayName === originalDisplayName;
      record('profile-update-and-restore', changed && restored,
        'A synthetic display-name update was verified and the original test-identity value was restored.');
    } catch {
      if (!restored) {
        try {
          await services.identityService.updateProfile(identityId, { displayName: originalDisplayName });
          const afterRestore = await services.identityService.getById(identityId);
          restored = Boolean(afterRestore) && afterRestore.displayName === originalDisplayName;
        } catch {}
      }
      record('profile-update-and-restore', false,
        restored ? 'The profile update failed but the original test value was restored.' : 'The profile update failed and restoration requires operator review.');
    }
  } else {
    record('profile-update-and-restore', false,
      'The synthetic identity must have a string displayName so the test can restore its original value.');
  }

  // Require an already-expired fixture from the customer authority itself;
  // do not sleep or manipulate DII's clock to manufacture expiry evidence.
  if (typeof provider.createExpiredSession === 'function') {
    try {
      const expired = await provider.createExpiredSession({ subject: expectedSubject, context: Object.freeze({ tenantId }) });
      const expiredToken = typeof expired === 'string' ? expired : expired?.sessionToken;
      const rejected = typeof expiredToken === 'string'
        ? await services.authenticationService.authenticate(expiredToken, { purpose: 'provider-conformance-expired-session' })
        : null;
      const cleaned = typeof expiredToken === 'string' &&
        typeof provider.cleanupExpiredSession === 'function' &&
        await provider.cleanupExpiredSession({
          sessionToken: expiredToken, context: Object.freeze({ tenantId }),
        }) === true;
      record('expired-session-rejection', typeof expiredToken === 'string' && rejected === null,
        'The customer authority rejects a previously issued session whose expiry has elapsed.');
      record('expired-session-fixture-cleanup', cleaned === true,
        'The provider-owned expired-session fixture was removed after the check.');
    } catch {
      record('expired-session-rejection', false, 'Expired-session enforcement could not be verified.');
    }
  } else {
    record('expired-session-rejection', false, 'The provider must supply an already-expired synthetic session fixture.');
  }

  try {
    const revoked = await services.authenticationService.logout(sessionToken, { purpose: 'provider-conformance' });
    record('session-revocation', revoked === true,
      'The customer provider confirms revocation of the synthetic session.');
  } catch {
    record('session-revocation', false, 'The customer provider could not revoke the synthetic session.');
  }

  try {
    const afterRevoke = await services.authenticationService.authenticate(sessionToken, { purpose: 'provider-conformance' });
    record('revocation-enforcement', afterRevoke === null,
      'A revoked customer session no longer authenticates.');
  } catch {
    record('revocation-enforcement', false, 'The revoked session could not be safely rechecked.');
  }

  return report();
}
