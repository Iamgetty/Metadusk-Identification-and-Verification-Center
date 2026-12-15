import test from 'node:test';
import assert from 'node:assert/strict';\nimport { generateKeyPairSync } from 'node:crypto';
import { createPortableIdentityRuntime } from '../adapters/portable-identity-runtime.mjs';
import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
} from '../src/portable-identity-credential-authority-contract.mjs';

const tenantId = 'mdi-conformance-portable-runtime';\nconst auditKeyPair = generateKeyPairSync('ed25519');
const env = {
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL: 'https://authority.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN: 'x'.repeat(48),
  IDENTITY_PORTABLE_CREDENTIAL_ISSUER: 'https://identity.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_AUDIENCE: 'https://client.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_ORIGIN: 'https://identity.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_RP_ID: 'example.test',\n  IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON: JSON.stringify([{\n    keyId: 'dii-runtime-audit-key',\n    publicJwk: auditKeyPair.publicKey.export({ format: 'jwk' }),\n  }]),
};

function readyResponse() {
  return new Response(JSON.stringify({
    ok: true,
    result: {
      status: 'ready',
      contractVersion: PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
      guarantees: Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.map(name => [name, true])),
    },
  }), { status: 200, headers: { 'content-type': 'application/json' } });
}

test('portable runtime composes credentials and OIDC state only after external authority readiness', async () => {
  const requests = [];
  const runtime = await createPortableIdentityRuntime({
    env,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async (url, options) => {
      requests.push({ url: String(url), options });
      return readyResponse();
    },
  });
  assert.equal(typeof runtime.credentialService.issueCredential, 'function');
  assert.equal(typeof runtime.oidcStateStore.saveOidcLoginState, 'function');
  assert.equal(await runtime.healthCheck(), true);
  assert.ok(requests.length >= 2);
  assert.ok(requests.every(request => request.options.redirect === 'error'));
  await runtime.close();
});

test('portable runtime refuses to start without trusted audit verification keys', async () => {\n  const invalidEnv = { ...env };\n  delete invalidEnv.IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON;\n  await assert.rejects(() => createPortableIdentityRuntime({\n    env: invalidEnv, tenantId, signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },\n    proofingVerifier: { verify: async () => ({ verified: true }) },\n    holderProofVerifier: { verifyAssertion: async () => true },\n    fetchImpl: async () => readyResponse(),\n  }), /trusted audit-verification public-key set is required/);\n});\n\ntest('portable runtime refuses to start when external authority readiness is incomplete', async () => {
  await assert.rejects(() => createPortableIdentityRuntime({
    env,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async () => new Response(JSON.stringify({
      ok: true, result: { status: 'ready', contractVersion: '1.0.0', guarantees: {} },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  }), error => error.code === 'PORTABLE_AUTHORITY_NOT_READY');
});
