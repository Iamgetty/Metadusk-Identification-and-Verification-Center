import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveCredentialAuthorityBoundary } from '../src/credential-authority-boundary.mjs';

test('first-party production disables both legacy DII credential and token flows', () => {
  assert.deepEqual(
    resolveCredentialAuthorityBoundary({ profile: 'first-party-production', masRegistrationRuntime: { healthCheck() {} } }),
    { disableLegacyPasswordFlows: true, disableLegacyTokenFlows: true },
  );
});

test('first-party production refuses to compose without the authenticated MAS registration runtime', () => {
  assert.throws(
    () => resolveCredentialAuthorityBoundary({ profile: 'first-party-production', masRegistrationRuntime: null }),
    error => error.code === 'DII_MAS_REGISTRATION_RUNTIME_REQUIRED',
  );
});

test('delegated and standalone profiles preserve their existing route behavior', () => {
  for (const profile of ['delegated-production', 'standalone', 'development']) {
    assert.deepEqual(
      resolveCredentialAuthorityBoundary({ profile, masRegistrationRuntime: null }),
      { disableLegacyPasswordFlows: false, disableLegacyTokenFlows: false },
    );
  }
});
