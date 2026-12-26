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
  IDENTITY_PORTABLE_AUDIT_WITNESS_URL: 'https://witness.example.test',
  IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN: 'w'.repeat(48),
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
      if (urlText.endsWith('/audit-witness/health')) {
        return new Response(JSON.stringify({ ok: true, result: {
          status: 'ready', atomicCompareAndSet: true, tenantIsolation: true, durable: true,
        } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (urlText.endsWith('/audit-witness/read')) {
        return new Response(JSON.stringify({ ok: true, result: null }), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      if (urlText.endsWith('/audit-witness/advance')) {
        const body = JSON.parse(options.body);
        return new Response(JSON.stringify({ ok: true, result: {
          advanced: true, treeSize: body.checkpoint.treeSize, rootHash: body.checkpoint.rootHash,
        } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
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
  assert.equal(typeof runtime.auditCheckpointWitness.verifyAndAdvance, 'function');
  const checkpoint = {
    version: 1,
    keyId: 'dii-runtime-audit-key',
    tenantId,
    treeSize: 1,
    rootHash: 'b'.repeat(64),
    issuedAt: Math.floor(Date.now() / 1000),
  };
  checkpoint.signature = sign(null, Buffer.from(JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]), 'utf8'), auditKeyPair.privateKey).toString('base64url');
  const witnessed = await runtime.credentialService.verifyAndWitnessAuditCheckpoint({
    tenantId, checkpoint, consistencyPath: [],
  });
  assert.equal(witnessed.appendOnlyVerified, true);
  assert.ok(requests.some(request => request.url.endsWith('/audit-witness/health')));
  assert.ok(requests.some(request => request.url.endsWith('/audit-witness/advance')));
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


test('portable runtime requires a configured independent audit checkpoint witness', async () => {
  const invalidEnv = { ...env };
  delete invalidEnv.IDENTITY_PORTABLE_AUDIT_WITNESS_URL;
  await assert.rejects(() => createPortableIdentityRuntime({
    env: invalidEnv,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async () => readyResponse(),
  }), /IDENTITY_PORTABLE_AUDIT_WITNESS_URL must be a valid HTTPS URL/);
});

test('portable runtime fails closed when independent audit witness is not durable and ready', async () => {
  await assert.rejects(() => createPortableIdentityRuntime({
    env,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async url => {
      if (String(url).endsWith('/audit-witness/health')) {
        return new Response(JSON.stringify({ ok: true, result: {
          status: 'ready', atomicCompareAndSet: true, tenantIsolation: true, durable: false,
        } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return readyResponse();
    },
  }), error => error.code === 'PORTABLE_AUDIT_WITNESS_NOT_READY');
});


test('portable runtime close is idempotent and disables health and provider creation', async () => {
  let requestCount = 0;
  const runtime = await createPortableIdentityRuntime({
    env,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async url => {
      requestCount += 1;
      if (String(url).endsWith('/audit-witness/health')) {
        return new Response(JSON.stringify({ ok: true, result: {
          status: 'ready', atomicCompareAndSet: true, tenantIsolation: true, durable: true,
        } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return readyResponse();
    },
  });

  await runtime.close();
  const requestsAfterFirstClose = requestCount;
  await runtime.close();

  assert.equal(await runtime.healthCheck(), false);
  await assert.rejects(() => runtime.createDelegatedOidcProvider(), /runtime is closed/);
  assert.equal(requestCount, requestsAfterFirstClose);
});


test('portable runtime health probe cannot report ready or continue probing after concurrent close', async () => {
  let authorityHealthCalls = 0;
  let releaseHealthProbe;
  let signalHealthProbeStarted;
  const healthProbeStarted = new Promise(resolve => { signalHealthProbeStarted = resolve; });
  const healthProbeGate = new Promise(resolve => { releaseHealthProbe = resolve; });

  const runtime = await createPortableIdentityRuntime({
    env,
    tenantId,
    signingKeyStore: { signClaims: async () => 'signed', verifyToken: () => null },
    proofingVerifier: { verify: async () => ({ verified: true }) },
    holderProofVerifier: { verifyAssertion: async () => true },
    fetchImpl: async url => {
      const urlText = String(url);
      if (urlText.endsWith('/healthCheck')) {
        authorityHealthCalls += 1;
        if (authorityHealthCalls === 3) {
          signalHealthProbeStarted();
          await healthProbeGate;
        }
        return readyResponse();
      }
      if (urlText.endsWith('/audit-witness/health')) {
        return new Response(JSON.stringify({ ok: true, result: {
          status: 'ready', atomicCompareAndSet: true, tenantIsolation: true, durable: true,
        } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return readyResponse();
    },
  });

  const health = runtime.healthCheck();
  await healthProbeStarted;
  await runtime.close();
  releaseHealthProbe();

  assert.equal(await health, false);
  assert.equal(authorityHealthCalls, 3,
    'health probe must not start OIDC-state or witness probes after runtime closure');
  assert.equal(await runtime.healthCheck(), false);
});
