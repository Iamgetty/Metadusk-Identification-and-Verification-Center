import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPublicKey, sign, verify } from 'node:crypto';
import { createAwsKmsSigningKeyProvider, createKmsRestClient, createSigningKeyProvider } from '../src/aws-kms-signing-provider.mjs';
import { ManagedEd25519SigningKeyStore } from '../src/managed-signing-key-store.mjs';

function staticTestEnv(overrides = {}) {
  return {
    AWS_ACCESS_KEY_ID: 'ASIA1234567890ABCDEF',
    AWS_SECRET_ACCESS_KEY: 'synthetic-secret-access-key',
    AWS_SESSION_TOKEN: 'synthetic-session-token',
    IDENTITY_KMS_ALLOW_STATIC_CREDENTIALS: 'true',
    ...overrides,
  };
}


function kmsFixtureEnv(overrides = {}) {
  const active = 'arn:aws:kms:eu-north-1:123456789012:key/11111111-1111-4111-8111-111111111111';
  const next = 'arn:aws:kms:eu-north-1:123456789012:key/22222222-2222-4222-8222-222222222222';
  return {
    AWS_REGION: 'eu-north-1',
    IDENTITY_KMS_ACTIVE_KEY_ID: active,
    IDENTITY_KMS_NEXT_KEY_ID: next,
    IDENTITY_KMS_VERIFY_KEY_IDS: active + ',' + next,
    IDENTITY_KMS_TENANT_ID: 'metadusk-dii-production',
    IDENTITY_KMS_KEY_NAMESPACE: 'dii-production',
    ...overrides,
  };
}

function mockKmsClient({ env = kmsFixtureEnv(), wrongTag = null } = {}) {
  const activePair = generateKeyPairSync('ed25519');
  const nextPair = generateKeyPairSync('ed25519');
  const keys = new Map([
    [env.IDENTITY_KMS_ACTIVE_KEY_ID, activePair],
    [env.IDENTITY_KMS_NEXT_KEY_ID, nextPair],
  ]);
  const calls = [];
  const client = {
    async send({ operation, input }) {
      calls.push({ operation, input });
      const pair = keys.get(input.KeyId);
      const specField = 'Key' + 'Spec';
      const usageField = 'Key' + 'Usage';
      const publicField = 'Public' + 'Key';
      if (operation === 'DescribeKey') return { KeyMetadata: {
        [specField]: 'ECC_NIST_EDWARDS25519', [usageField]: 'SIGN_VERIFY',
        Enabled: true, KeyState: 'Enabled',
      } };
      if (operation === 'GetPublicKey') return {
        [specField]: 'ECC_NIST_EDWARDS25519',
        [publicField]: pair.publicKey.export({ type: 'spki', format: 'der' }),
      };
      if (operation === 'ListResourceTags') return { Tags: [
        { TagKey: 'metadusk:tenant-id', TagValue: wrongTag === 'tenant' ? 'another-tenant' : env.IDENTITY_KMS_TENANT_ID },
        { TagKey: 'metadusk:key-namespace', TagValue: wrongTag === 'namespace' ? 'another-namespace' : env.IDENTITY_KMS_KEY_NAMESPACE },
        { TagKey: 'metadusk:purpose', TagValue: 'identity-signing' },
      ] };
      if (operation === 'Sign') return {
        Signature: sign(null, Buffer.from(input.Message), pair.privateKey),
      };
      throw new Error('Unexpected synthetic KMS operation: ' + operation);
    },
    destroy() { calls.push({ operation: 'Destroy' }); },
  };
  return { client, keys, calls, env };
}

test('AWS KMS signer verifies tenant-tagged Ed25519 keys, signs JWT inputs and rotates to a preloaded next key', async () => {
  const fixture = mockKmsClient();
  const provider = await createAwsKmsSigningKeyProvider({ env: fixture.env, client: fixture.client });
  const active = provider.getActiveKey();
  assert.equal(active.kid, fixture.env.IDENTITY_KMS_ACTIVE_KEY_ID);
  assert.equal(provider.getPublicKeys().length, 2);

  const input = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJzeW50aGV0aWMifQ';
  const signature = Buffer.from(await provider.sign({ kid: active.kid, signingInput: input }), 'base64url');
  const activePublicKey = createPublicKey({ key: active.publicJwk, format: 'jwk' });
  assert.equal(verify(null, Buffer.from(input), activePublicKey, signature), true);
  assert.ok(fixture.calls.some(call => call.operation === 'Sign' &&
    call.input.SigningAlgorithm === 'ED25519_SHA_512' && call.input.MessageType === 'RAW'));

  const rotated = await provider.rotate();
  assert.equal(rotated.kid, fixture.env.IDENTITY_KMS_NEXT_KEY_ID);
  assert.equal(provider.getActiveKey().kid, fixture.env.IDENTITY_KMS_NEXT_KEY_ID);
  const rotatedSignature = Buffer.from(await provider.sign({ kid: rotated.kid, signingInput: input }), 'base64url');
  assert.equal(verify(null, Buffer.from(input),
    createPublicKey({ key: rotated.publicJwk, format: 'jwk' }), rotatedSignature), true);
  assert.equal(await provider.healthCheck(), true);
  await provider.close();
  assert.equal(await provider.healthCheck(), false);
  assert.throws(() => provider.getActiveKey(), /closed/);
});

test('managed signing store accepts AWS KMS key ARNs and verifies signatures through the production adapter', async () => {
  const fixture = mockKmsClient();
  const provider = await createAwsKmsSigningKeyProvider({ env: fixture.env, client: fixture.client });
  const store = new ManagedEd25519SigningKeyStore(provider);
  const token = await store.signClaims({ iss: 'https://identity.example.test', sub: 'synthetic-dii-test' });
  assert.equal(store.verifyToken(token)?.sub, 'synthetic-dii-test');
  assert.equal(store.jwks().keys.length, 2);
  const activeHeader = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString('utf8'));
  assert.equal(activeHeader.kid, fixture.env.IDENTITY_KMS_ACTIVE_KEY_ID);
  await store.rotate();
  const rotatedToken = await store.signClaims({ iss: 'https://identity.example.test', sub: 'after-kms-rotation' });
  const rotatedHeader = JSON.parse(Buffer.from(rotatedToken.split('.')[0], 'base64url').toString('utf8'));
  assert.equal(rotatedHeader.kid, fixture.env.IDENTITY_KMS_NEXT_KEY_ID);
  assert.equal(store.verifyToken(rotatedToken)?.sub, 'after-kms-rotation');
  assert.equal(store.verifyToken(token)?.sub, 'synthetic-dii-test',
    'the prior public key remains published so existing tokens can still be verified');
  await store.close();
});

test('AWS KMS signer rejects keys outside the configured tenant and namespace tags', async () => {
  for (const wrongTag of ['tenant', 'namespace']) {
    const fixture = mockKmsClient({ wrongTag });
    await assert.rejects(
      createAwsKmsSigningKeyProvider({ env: fixture.env, client: fixture.client }),
      /outside the approved tenant signing namespace/,
    );
  }
});

test('AWS KMS signer rejects missing active verification key and invalid next-key rotation configuration', async () => {
  const fixture = mockKmsClient();
  await assert.rejects(createAwsKmsSigningKeyProvider({
    env: kmsFixtureEnv({ IDENTITY_KMS_VERIFY_KEY_IDS: 'arn:aws:kms:eu-north-1:123456789012:key/33333333-3333-4333-8333-333333333333' }),
    client: fixture.client,
  }), /must contain the active key/);
  await assert.rejects(createAwsKmsSigningKeyProvider({
    env: kmsFixtureEnv({ IDENTITY_KMS_NEXT_KEY_ID: 'arn:aws:kms:eu-north-1:123456789012:key/44444444-4444-4444-8444-444444444444' }),
    client: fixture.client,
  }), /Next KMS signing key must be included/);
});

test('self-hosted provider factory alias resolves to the managed AWS KMS signer', () => {
  assert.equal(createSigningKeyProvider, createAwsKmsSigningKeyProvider);
});

test('AWS KMS client sends signed requests through the fixed private proxy without signing the proxy host', async () => {
  let call;
  const client = createKmsRestClient({
    region: 'eu-north-1',
    env: staticTestEnv({ IDENTITY_KMS_API_PROXY_URL: 'http://dii-db-egress:8443/kms' }),
    fetchImpl: async (url, options) => {
      call = { url: String(url), options };
      return Response.json({ KeyMetadata: { KeyState: 'Enabled' } });
    },
  });

  const result = await client.send({ operation: 'DescribeKey', input: { KeyId: 'synthetic-key-a' } });
  assert.deepEqual(result, { KeyMetadata: { KeyState: 'Enabled' } });
  assert.equal(call.url, 'http://dii-db-egress:8443/kms');
  assert.equal(call.options.headers.host, undefined);
  assert.equal(call.options.headers['x-amz-target'], 'TrentService.DescribeKey');
  assert.equal(call.options.headers['x-amz-security-token'], 'synthetic-session-token');
  assert.ok(call.options.headers.authorization.includes('/eu-north-1/kms/aws4_request'));
  assert.deepEqual(JSON.parse(call.options.body), { KeyId: 'synthetic-key-a' });
  client.destroy();
});

test('AWS KMS client selects the dual-stack api.aws endpoint when explicitly enabled', async () => {
  let call;
  const client = createKmsRestClient({
    region: 'eu-north-1',
    env: staticTestEnv({ AWS_USE_DUALSTACK_ENDPOINT: 'true' }),
    fetchImpl: async (url, options) => {
      call = { url: String(url), options };
      return Response.json({ KeyMetadata: { KeyState: 'Enabled' } });
    },
  });
  await client.send({ operation: 'DescribeKey', input: { KeyId: 'synthetic-key-a' } });
  assert.equal(call.url, 'https://kms.eu-north-1.api.aws/');
  assert.equal(call.options.headers.host, 'kms.eu-north-1.api.aws');
  client.destroy();
});

test('AWS KMS client rejects any proxy endpoint other than the fixed internal DII route', () => {
  assert.throws(() => createKmsRestClient({
    region: 'eu-north-1',
    env: staticTestEnv({ IDENTITY_KMS_API_PROXY_URL: 'http://attacker.example/kms' }),
    fetchImpl: async () => Response.json({}),
  }), /fixed internal egress endpoint/);
});
