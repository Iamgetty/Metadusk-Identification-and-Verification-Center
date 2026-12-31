import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDiiMasRegistrationTrustProvider,
  createDiiMasAuthorizationTrustProvider,
} from '../deploy/providers/mas-dii-production-trust-provider.mjs';

test('MAS registration trust provider refuses to start without an explicit production region', async () => {
  await assert.rejects(
    createDiiMasRegistrationTrustProvider({ env: {} }),
    /AWS_REGION is required/,
  );
});

test('MAS authorization trust provider refuses to start outside eu-north-1', async () => {
  await assert.rejects(
    createDiiMasAuthorizationTrustProvider({ env: { AWS_REGION: 'us-east-1' } }),
    /restricted to eu-north-1/,
  );
});
