import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { qualifyDiiSigner } from '../cloudflare/dii-signer-qualification.mjs';


function fixture({ tamperSignature = false, wrongKey = false, wrongProvider = false, transportError = false, invalidResponse = false, genericUpstreamFailure = false, upstreamDiagnostic = null } = {}) {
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
          if (transportError) throw new Error('synthetic transport failure');
          if (invalidResponse) return new Response('not-json', { status: 200, headers: { 'content-type': 'text/plain' } });
          if (genericUpstreamFailure) return Response.json({ error: 'unavailable' }, { status: 503 });
          if (upstreamDiagnostic) return Response.json({ diagnostic: upstreamDiagnostic }, { status: 503 });
          if (url.pathname.endsWith('/health')) {
            return Response.json({
              status: 'ready',
              provider: wrongProvider ? 'cloudflare-worker' : 'aws-kms',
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
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_key_discovery_invalid/);
});

test('read-only DII signer qualification rejects a signature that does not verify', async () => {
  const { env } = fixture({ tamperSignature: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_signature_invalid/);
});

test('read-only DII signer qualification fails closed when signer authorization is absent', async () => {
  const { env } = fixture();
  delete env.DII_QUALIFICATION_SHARED_SECRET;
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_qualification_configuration_invalid/);
});

test('read-only DII signer qualification classifies a service-binding transport failure without exposing details', async () => {
  const { env } = fixture({ transportError: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_transport_error/);
});

test('read-only DII signer qualification transport telemetry excludes exception content', async () => {
  const { env } = fixture({ transportError: true });
  const originalWarn = console.warn;
  const records = [];
  console.warn = (...args) => records.push(args);
  try {
    env.DII_SIGNER.fetch = async () => {
      throw new Error('https://private.example/path?token=synthetic-secret person@example.com');
    };
    await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_transport_error/);
  } finally {
    console.warn = originalWarn;
  }
  assert.equal(records.length, 2);
  assert.deepEqual(records.map(record => record[1].endpoint).sort(), ['health', 'keys']);
  for (const record of records) {
    assert.deepEqual(record[0], 'dii_signer_transport_failure');
    assert.deepEqual(Object.keys(record[1]), ['endpoint']);
    assert.doesNotMatch(JSON.stringify(record), /private\\.example|synthetic-secret|person@example\\.com|token=/);
  }
});

test('read-only DII signer qualification classifies an invalid signer response safely', async () => {
  const { env } = fixture({ invalidResponse: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_response_invalid/);
});

test('read-only DII signer qualification classifies an upstream failure without a trusted diagnostic', async () => {
  const { env } = fixture({ genericUpstreamFailure: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_upstream_unclassified/);
});


test('read-only DII signer qualification rejects a non-KMS signing provider', async () => {
  const { env } = fixture({ wrongProvider: true });
  await assert.rejects(() => qualifyDiiSigner(env), /SIGNER_DIAGNOSTIC_signer_key_discovery_invalid/);
});


test('read-only DII signer qualification preserves allowlisted endpoint-specific KMS transport diagnostics', async t => {
  for (const diagnostic of [
    'kms_health_transport_error',
    'kms_keys_transport_error',
    'kms_sign_transport_error',
    'kms_health_transport_timeout_error',
    'kms_health_transport_network_error',
    'kms_health_transport_unknown_error',
    'kms_keys_transport_timeout_error',
    'kms_keys_transport_network_error',
    'kms_keys_transport_unknown_error',
    'kms_sign_transport_timeout_error',
    'kms_sign_transport_network_error',
    'kms_sign_transport_unknown_error',
  ]) {
    await t.test(diagnostic, async () => {
      const { env } = fixture({ upstreamDiagnostic: diagnostic });
      await assert.rejects(
        () => qualifyDiiSigner(env),
        new RegExp('SIGNER_DIAGNOSTIC_' + diagnostic),
      );
    });
  }
});
