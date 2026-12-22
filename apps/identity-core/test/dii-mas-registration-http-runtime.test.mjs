import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasRegistrationHttpRuntime, createDiiMasRegistrationHttpServer } from '../src/dii-mas-registration-http-runtime.mjs';
import { DiiMasRegistrationHttpAdapter } from '../src/dii-mas-registration-http-adapter.mjs';

test('DII runtime composes the concrete signed service channel with registration authority', () => {
  const registrationService = { async registerIdentity() { return { status: 'created' }; }, async consumeServiceNonce() { return true; } };
  const runtime = createDiiMasRegistrationHttpRuntime({
    registrationService,
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => ({ active: true, serviceIdentity: 'mas', publicKey: { asymmetricKeyType: 'ed25519' } }),
    replayLedger: { async consume() { return true; } },
    diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
    authorizeOperation: async () => true,
    authorizeOperation: async ({ serviceIdentity, operation, tenantId, clientId, principalType }) =>
      serviceIdentity === 'mas' && operation === 'dii.identity.register' && tenantId === 'tenant-a' && clientId === 'client-a' && principalType === 'person',
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
  });
  assert.ok(runtime.adapter instanceof DiiMasRegistrationHttpAdapter);
  assert.equal(runtime.adapter.registrationService, registrationService);
  assert.equal(typeof runtime.serviceChannel.verifySignedRequest, 'function');
  assert.equal(typeof runtime.serviceChannel.signResponse, 'function');
});

test('DII runtime fails closed when durable replay authority is absent', () => {
  assert.throws(() => createDiiMasRegistrationHttpRuntime({
    registrationService: { async registerIdentity() {} },
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => null,
    diiSigningKeyProvider: async () => null,
    authorizeOperation: async () => false,
    authorizeOperation: async () => true,
  }), /durable service-nonce consumption/);
});

test('dedicated MAS listener refuses to start without explicit mTLS certificate material', () => {
  const runtime = createDiiMasRegistrationHttpRuntime({
    registrationService: { async registerIdentity() {}, async consumeServiceNonce() { return true; } },
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => ({ active: true, serviceIdentity: 'mas', publicKey: { asymmetricKeyType: 'ed25519' } }),
    replayLedger: { async consume() { return true; } },
    diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
    authorizeOperation: async () => false,
  });
  assert.throws(() => createDiiMasRegistrationHttpServer({ adapter: runtime.adapter }), /server key, certificate and client CA/);
});
