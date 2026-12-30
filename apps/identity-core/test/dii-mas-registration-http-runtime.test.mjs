import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasRegistrationHttpRuntime, createDiiMasRegistrationHttpServer, readBoundedDiiMasRequestBody } from '../src/dii-mas-registration-http-runtime.mjs';
import { DiiMasRegistrationHttpAdapter } from '../src/dii-mas-registration-http-adapter.mjs';

test('bounded MAS request reader returns exact bytes and rejects empty or oversized bodies', async () => {
  const body = await readBoundedDiiMasRequestBody((async function* () {
    yield Buffer.from('{"tenantId":');
    yield Buffer.from('"tenant-a"}');
  })(), 64);
  assert.equal(body.toString('utf8'), '{"tenantId":"tenant-a"}');
  await assert.rejects(
    readBoundedDiiMasRequestBody((async function* () { yield Buffer.from('12345'); })(), 4),
    { status: 413 },
  );
  await assert.rejects(
    readBoundedDiiMasRequestBody((async function* () {})(), 4),
    { status: 400 },
  );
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
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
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


test('DII registration runtime refuses to compose without explicit signature freshness', () => {
  assert.throws(() => createDiiMasRegistrationHttpRuntime({
    registrationService: { async registerIdentity() {}, async consumeServiceNonce() { return true; } },
    expectedAuthority: 'dii.example.test',
    resolvePeerCertificate: async () => ({ active: true, serviceIdentity: 'mas' }),
    resolveMasPublicKey: async () => null,
    authorizeOperation: async () => true,
    diiSigningKeyProvider: async () => null,
  }), /explicit freshness policy/);
});
