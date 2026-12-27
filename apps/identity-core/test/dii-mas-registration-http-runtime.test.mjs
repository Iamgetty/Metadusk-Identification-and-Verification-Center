import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasRegistrationHttpRuntime, createDiiMasRegistrationHttpServer } from '../src/dii-mas-registration-http-runtime.mjs';
import { DiiMasRegistrationHttpAdapter } from '../src/dii-mas-registration-http-adapter.mjs';

test('registration listener erases temporary request chunks after concatenation', async () => {
  const source = (await import('node:fs/promises')).readFile(new URL('../src/dii-mas-registration-http-runtime.mjs', import.meta.url), 'utf8');
  const text = await source;
  assert.match(text, /finally\s*\{\s*\/\/ Buffer\.concat creates the retained body; erase every temporary chunk copy\.\s*for \(const part of chunks\) part\.fill\(0\);/);
});

test('DII runtime composes the concrete signed service channel with registration authority', () => {
  const registrationService = { async registerIdentity() { return { status: 'created' }; }, async consumeServiceNonce() { return true; } };
  const runtime = createDiiMasRegistrationHttpRuntime({
    registrationService,
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => ({ active: true, serviceIdentity: 'mas', publicKey: { asymmetricKeyType: 'ed25519' } }),
    authorizeOperation: async () => true,
    diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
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
    authorizeOperation: async () => true,
    diiSigningKeyProvider: async () => null,
  }), /durable service-nonce consumption/);
});

test('DII runtime fails closed without a tenant/client operation authorizer', () => {
  assert.throws(() => createDiiMasRegistrationHttpRuntime({
    registrationService: { async registerIdentity() {}, async consumeServiceNonce() { return true; } },
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => null,
    diiSigningKeyProvider: async () => null,
  }), /tenant\/client operation authorization resolver/);
});

test('dedicated MAS listener refuses to start without explicit mTLS certificate material', () => {
  const runtime = createDiiMasRegistrationHttpRuntime({
    registrationService: { async registerIdentity() {}, async consumeServiceNonce() { return true; } },
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => ({ active: true, serviceIdentity: 'mas', publicKey: { asymmetricKeyType: 'ed25519' } }),
    authorizeOperation: async () => true,
    diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
  });
  assert.throws(() => createDiiMasRegistrationHttpServer({ adapter: runtime.adapter }), /server key, certificate and client CA/);
});

test('DII runtime composes the optional durable MAS subject-resolution authority', () => {
  const registrationService = { async registerIdentity() { return { status: 'created' }; }, async consumeServiceNonce() { return true; } };
  const subjectResolutionService = { async resolveSubject() { return { status: 'not_found' }; } };
  const runtime = createDiiMasRegistrationHttpRuntime({
    registrationService, subjectResolutionService,
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => ({ active: true, serviceIdentity: 'mas', publicKey: { asymmetricKeyType: 'ed25519' } }),
    authorizeOperation: async () => true,
    diiSigningKeyProvider: async () => ({ active: true, keyId: 'dii-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
  });
  assert.equal(runtime.adapter.subjectResolutionService, subjectResolutionService);
  assert.equal(typeof runtime.adapter.resolveSubject, 'function');
});
