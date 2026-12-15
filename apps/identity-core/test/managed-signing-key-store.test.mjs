import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { ManagedEd25519SigningKeyStore, SIGNING_KEY_PROVIDER_CONTRACT_VERSION } from '../src/managed-signing-key-store.mjs';

function providerFixture() {
  const keys = new Map();
  let activeKid;
  const create = () => {
    const pair = generateKeyPairSync('ed25519');
    const publicJwk = pair.publicKey.export({ format: 'jwk' });
    const thumbprint = JSON.stringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x });
    const kid = createHash('sha256').update(thumbprint).digest('base64url');
    keys.set(kid, { pair, publicJwk });
    activeKid = kid;
    return { kid, publicJwk };
  };
  create();
  return {
    contractVersion: SIGNING_KEY_PROVIDER_CONTRACT_VERSION,
    keys,
    getActiveKey: () => ({ kid: activeKid, publicJwk: keys.get(activeKid).publicJwk }),
    getPublicKeys: () => [...keys].map(([kid, value]) => ({ kid, publicJwk: value.publicJwk })),
    sign: async ({ kid, signingInput }) => sign(null, Buffer.from(signingInput), keys.get(kid).pair.privateKey).toString('base64url'),
    rotate: async () => create(),
    healthCheck: async () => true,
  };
}

test('managed signer advertises rotation only when its provider supports it', () => {
  const rotatingProvider = providerFixture();
  const rotatingStore = new ManagedEd25519SigningKeyStore(rotatingProvider);
  assert.equal(typeof rotatingStore.rotate, 'function');
  assert.equal(rotatingStore.capabilities.keyRotation, true);

  const fixedProvider = providerFixture();
  delete fixedProvider.rotate;
  const fixedStore = new ManagedEd25519SigningKeyStore(fixedProvider);
  assert.equal(typeof fixedStore.rotate, 'function');
  assert.equal(fixedStore.capabilities.keyRotation, false);
});

test('managed provider signs JWTs remotely and verifies using published public keys only', async () => {
  const provider = providerFixture(), store = new ManagedEd25519SigningKeyStore(provider);
  const token = await store.signClaims({ sub: 'mdi_test', aud: 'api', exp: 1234567890 });
  assert.equal(store.verifyToken(token).sub, 'mdi_test');
  assert.equal(store.jwks().keys.length, 1);
  assert.equal(store.jwks().keys[0].kid, provider.getActiveKey().kid);
  assert.equal(JSON.stringify(store.jwks()).includes('privateKey'), false);
});

test('managed provider rotation publishes new key and continues verifying previous key', async () => {
  const provider = providerFixture(), store = new ManagedEd25519SigningKeyStore(provider);
  const oldToken = await store.signClaims({ sub: 'old' });
  const oldKid = provider.getActiveKey().kid;
  const newKid = await store.rotate();
  const newToken = await store.signClaims({ sub: 'new' });
  assert.notEqual(newKid, oldKid);
  assert.equal(store.verifyToken(oldToken).sub, 'old');
  assert.equal(store.verifyToken(newToken).sub, 'new');
  assert.equal(store.jwks().keys.length, 2);
});

test('managed provider rejects invalid signatures, unknown key IDs and malformed JWTs', async () => {
  const store = new ManagedEd25519SigningKeyStore(providerFixture());
  const token = await store.signClaims({ sub: 'safe' });
  const parts = token.split('.');
  assert.equal(store.verifyToken(parts[0] + '.' + parts[1] + '.' + 'A'.repeat(86)), null);
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'unknown' })).toString('base64url');
  assert.equal(store.verifyToken(header + '.' + parts[1] + '.' + parts[2]), null);
  assert.equal(store.verifyToken('not.a.jwt'), null);
});

test('managed provider validates its contract, metadata and optional health check', async () => {
  assert.equal(SIGNING_KEY_PROVIDER_CONTRACT_VERSION, '1.0.0');
  assert.throws(() => new ManagedEd25519SigningKeyStore({}), /must implement/);
  const provider = providerFixture();
  delete provider.healthCheck;
  const store = new ManagedEd25519SigningKeyStore(provider);
  assert.equal(await store.healthCheck(), true);
  provider.getPublicKeys = () => [];
  assert.throws(() => store.jwks(), /between 1 and 12/);
});

test('managed provider does not accept a signature with the wrong encoding or length', async () => {
  const provider = providerFixture();
  provider.sign = async () => 'not-a-signature';
  const store = new ManagedEd25519SigningKeyStore(provider);
  await assert.rejects(store.signClaims({ sub: 'test' }), /invalid Ed25519 signature/);
});

test('managed provider rejects public-key metadata that is not Ed25519', () => {
  const provider = providerFixture();
  provider.getActiveKey = () => ({ kid: 'bad', publicJwk: { kty: 'RSA', n: 'x', e: 'AQAB' } });
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /invalid Ed25519 public-key metadata/);
});

test('managed provider never publishes or accepts private JWK parameters', () => {
  const provider = providerFixture();
  const active = provider.getActiveKey();
  provider.getActiveKey = () => ({ ...active, publicJwk: { ...active.publicJwk, d: 'private-material' } });
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /invalid Ed25519 public-key metadata/);
});

test('provider rotation cannot silently drop the newly active public key', async () => {
  const provider = providerFixture();
  provider.rotate = async () => ({ kid: 'missing', publicJwk: provider.getActiveKey().publicJwk });
  const store = new ManagedEd25519SigningKeyStore(provider);
  await assert.rejects(store.rotate(), /does not match its published public-key record/);
});


test('managed signing provider rejects missing and unsupported contract versions', () => {
  const provider = providerFixture();
  delete provider.contractVersion;
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /contractVersion must equal 1.0.0/);
  provider.contractVersion = '0.9.0';
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /contractVersion must equal 1.0.0/);
});


test('active signing key must match the public key published for its key ID', () => {
  const provider = providerFixture();
  const active = provider.getActiveKey();
  const otherPair = generateKeyPairSync('ed25519');
  const otherPublicJwk = otherPair.publicKey.export({ format: 'jwk' });
  provider.getActiveKey = () => ({ kid: active.kid, publicJwk: otherPublicJwk });
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /must match its published public-key record/);
});

test('rotation must publish the exact public key returned for the new active key', async () => {
  const provider = providerFixture();
  const store = new ManagedEd25519SigningKeyStore(provider);
  const originalRotate = provider.rotate;
  provider.rotate = async () => {
    const rotated = await originalRotate();
    const otherPair = generateKeyPairSync('ed25519');
    return { kid: rotated.kid, publicJwk: otherPair.publicKey.export({ format: 'jwk' }) };
  };
  await assert.rejects(store.rotate(), /does not match its published public-key record/);
});


test('managed provider rejects private, symmetric, unknown and mismatched JWK metadata', () => {
  for (const patch of [
    { k: 'symmetric-secret-material' },
    { key_ops: ['sign'] },
    { custom: 'unrecognized' },
    { kid: 'different-key-id' },
  ]) {
    const provider = providerFixture();
    const active = provider.getActiveKey();
    provider.getActiveKey = () => ({ kid: active.kid, publicJwk: { ...active.publicJwk, ...patch } });
    assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /invalid Ed25519 public-key metadata/);
  }
});

test('managed provider rejects non-canonical Ed25519 public key encodings', () => {
  const provider = providerFixture();
  const active = provider.getActiveKey();
  provider.getActiveKey = () => ({
    kid: active.kid,
    publicJwk: { ...active.publicJwk, x: active.publicJwk.x.slice(0, 42) + 'B' },
  });
  assert.throws(() => new ManagedEd25519SigningKeyStore(provider), /invalid Ed25519 public-key metadata/);
});


test('managed provider cannot issue a JWT with a well-formed but invalid signature', async () => {
  const provider = providerFixture();
  provider.sign = async () => Buffer.alloc(64, 7).toString('base64url');
  const store = new ManagedEd25519SigningKeyStore(provider);
  await assert.rejects(store.signClaims({ sub: 'synthetic-invalid-signature' }), /invalid Ed25519 signature/);
});

test('managed provider rejects non-canonical Ed25519 signature encoding', async () => {
  const provider = providerFixture();
  const originalSign = provider.sign;
  provider.sign = async args => {
    const signature = await originalSign(args);
    return signature.slice(0, 85) + (signature.endsWith('A') ? 'B' : 'A');
  };
  const store = new ManagedEd25519SigningKeyStore(provider);
  await assert.rejects(store.signClaims({ sub: 'synthetic-noncanonical-signature' }), /invalid Ed25519 signature/);
});
