import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { qualifyDiiSigner } from '../cloudflare/dii-signer-qualification.mjs';


function fixture({ tamperSignature = false, wrongKey = false } = {}) {
  const pair = generateKeyPairSync('ed25519');
  const publicJwk = { ...pair.publicKey.export({ format: 'jwk' }), kid: 'dii-test-ed25519' };
  const calls = [];
  const secret = 'synthetic-dii-state-authority-secret-123456789';
  return {
    calls,
    env: {
      DII_QUALIFICATION_SHARED_SECRET: secret,
      DII_SIGNER: {
        fetch: async request => {
          const url = new URL(request.url);
          calls.push({ path: url.pathname, method: request.method });
          assert.equal(request.headers.get('x-dii-qualification-authorization'), secret);
          if (url.pathname.endsWith('/health')) {
            return Response.json({
              status: 'ready',
              activeKid: 'dii-test-ed25519',
              keyIds: ['dii-test-ed25519'],
            });
          }
          if (url.pathname.endsWith('/keys')) {
            return Response.json({
              keys: [{ kid: 'dii-test-ed25519', publicJwk: wrongKey ? { ...publicJwk, x: 'A'.repeat(42) + 'B' } : publicJwk }],
            });
          }
          const body = await request.json();
          const raw = sign(null, Buffer.from(body.signingInput), pair.privateKey);
          const signature = (tamperSignature ? Buffer.alloc(64) : raw).toString('base64url');
          return Response.json({ kid: 'dii-test-ed25519', signature });
        },
      },
    },
  };
}

test('read-only DII signer qualification performs authenticated discovery and verifies a synthetic signature', async () => {
  const { env, calls } = fixture();
  const result = await qualifyDiiSigner(env);
  assert.deepEqual(result, {
    status: 'ready',
    activeKid: 'dii-test-ed25519',
    keyIds: ['dii-test-ed25519'],
    signatureVerified: true,
    historicalKmsKeyContinuity: 'not_checked',
  });
  assert.deepEqual(calls.map(call => call.path).sort(), [
    '/internal/signing/v1/health',
    '/internal/signing/v1/keys',
    '/internal/signing/v1/sign',
  ]);
  assert.equal(calls.find(call => call.path.endsWith('/sign')).method, 'POST');
});

test('read-only DII signer qualification rejects an invalid public key', async () => {
  const { env } = fixture({ wrongKey: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_KEY_DISCOVERY_INVALID/);
});

test('read-only DII signer qualification rejects a signature that does not verify', async () => {
  const { env } = fixture({ tamperSignature: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_SIGNATURE_INVALID/);
});

test('read-only DII signer qualification fails closed when signer authorization is absent', async () => {
  const { env } = fixture();
  delete env.DII_QUALIFICATION_SHARED_SECRET;
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_qualification_configuration_invalid/);
});
