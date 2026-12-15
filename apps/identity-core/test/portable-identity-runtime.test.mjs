import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createPortableIdentityRuntime } from '../adapters/portable-identity-runtime.mjs';
import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
} from '../src/portable-identity-credential-authority-contract.mjs';

const tenantId = 'mdi-conformance-portable-runtime';
const auditKeyPair = generateKeyPairSync('ed25519');
const env = {
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL: 'https://authority.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN: 'x'.repeat(48),
  IDENTITY_PORTABLE_CREDENTIAL_ISSUER: 'https://identity.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_AUDIENCE: 'https://client.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_ORIGIN: 'https://identity.example.test',
  IDENTITY_PORTABLE_CREDENTIAL_RP_ID: 'example.test',
  IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON: JSON.stringify([{
    keyId: 'dii-runtime-audit-key',
    publicJwk: auditKeyPair.publicKey.export({ format: 'jwk' }),
  }]),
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
      const urlText = String(url);
      requests.push({ url: urlText, options });
      if (urlText.endsWith('/verifyAuditHistory')) {
        const digest = 'a'.repeat(64);
        const issuedAt = Math.floor(Date.now() / 1000);
        const payload = JSON.stringify([1, 'dii-runtime-audit-key', tenantId, 'runtime-receipt-1', digest, issuedAt]);
        const proof = {
          version: 1,
          keyId: 'dii-runtime-audit-key',
          tenantId,
          receiptId: 'runtime-receipt-1',
          digest,
          issuedAt,
          signature: sign(null, Buffer.from(payload, 'utf8'), auditKeyPair.privateKey).toString('base64url'),
        };
        return new Response(JSON.stringify({ ok: true, result: { proof } }), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      return readyResponse();
    },
  });
  assert.equal(typeof runtime.credentialService.issueCredential, 'function');
  const audit = await runtime.credentialService.verifyAuditHistory({
    tenantId, receiptId: 'runtime-receipt-1',
  });
  assert.equal(audit.verified, true);
  assert.equal(audit.proof.keyId, 'dii-runtime-audit-key');
  assert.equal(typeof runtime.oidcStateStore.saveOidcLoginState, 'function');
  assert.equal(await runtime.healthCheck(), true);
  assert.ok(requests.length >= 2);
  assert.ok(requests.every(request => request.options.redirect === 'error'));
  await runtime.close();
});

test('portable runtime refuses to start without trusted audit verification keys', async () => {
  const invalidEnv = { ...env };
  delete invalidEnv.IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON;
  await assert.rejects(() => createPortableIdentityRuntime({
    env: invalidEnv, tenantId, signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async () => readyResponse(),
  }), /trusted audit-verification public-key set is required/);
});

test('portable runtime refuses to start when external authority readiness is incomplete', async () => {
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
