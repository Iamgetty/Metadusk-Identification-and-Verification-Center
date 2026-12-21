import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signEd25519, verify as verifyEd25519 } from 'node:crypto';
import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDiiMasAuthorizationTrustProvider } from '../src/dii-mas-production-trust-provider.mjs';

test('production MAS trust provider pins peer, tenant, freshness and KMS response signing', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dii-mas-trust-'));
  const masKeys = generateKeyPairSync('ed25519');
  const kmsKeys = generateKeyPairSync('ed25519');
  const fingerprint = 'A'.repeat(64);
  const san = 'spiffe://metadusk.example/mas/production';
  const paths = {
    serverKey: join(directory, 'server.key'),
    serverCert: join(directory, 'server.crt'),
    clientCa: join(directory, 'mas-client-ca.crt'),
    masPublic: join(directory, 'mas-public.pem'),
  };
  await Promise.all([
    writeFile(paths.serverKey, 'test-only-private-key'),
    writeFile(paths.serverCert, 'test-only-server-certificate'),
    writeFile(paths.clientCa, 'test-only-client-ca'),
    writeFile(paths.masPublic, masKeys.publicKey.export({ type: 'spki', format: 'pem' })),
  ]);
  await chmod(paths.serverKey, 0o600);

  const keyId = 'alias/test-dii-mas-response';
  const client = {
    async send({ operation, input }) {
      if (operation === 'DescribeKey') return { KeyMetadata: {
        KeySpec: 'ECC_NIST_EDWARDS25519', // gitleaks:allow — public AWS enum fixture, not secret
        KeyUsage: 'SIGN_VERIFY', Enabled: true, KeyState: 'Enabled',
      } };
      if (operation === 'GetPublicKey') return {
        PublicKey: kmsKeys.publicKey.export({ type: 'spki', format: 'der' }),
      };
      if (operation === 'ListResourceTags') return { Tags: [
        { TagKey: 'Environment', TagValue: 'production' },
        { TagKey: 'Workload', TagValue: 'DII-MAS-Authorization' },
        { TagKey: 'Purpose', TagValue: 'MAS authorization RFC9421 response signing' },
      ] };
      if (operation === 'Sign') return {
        Signature: signEd25519(null, Buffer.from(input.Message), kmsKeys.privateKey).toString('base64'),
      };
      throw new Error('Unexpected KMS operation: ' + operation);
    },
  };
  const env = {
    AWS_REGION: 'eu-north-1',
    IDENTITY_MAS_AUTHORIZATION_RESPONSE_KMS_KEY_ID: keyId,
    IDENTITY_MAS_AUTHORIZATION_RESPONSE_KEY_ID: 'dii-mas-response-ed25519-v1',
    IDENTITY_MAS_AUTHORIZATION_MAS_PEER_ID: 'mas-production',
    IDENTITY_MAS_AUTHORIZATION_TENANT_ID: 'metadusk-production',
    IDENTITY_MAS_AUTHORIZATION_MAS_KEY_ID: 'mas-ed25519-2026-01',
    IDENTITY_MAS_AUTHORIZATION_MAS_URI_SAN: san,
    IDENTITY_MAS_AUTHORIZATION_MAS_CERT_SHA256: fingerprint,
    IDENTITY_MAS_AUTHORIZATION_EXPECTED_AUTHORITY: 'dii.internal.metadusk.example:9443',
    IDENTITY_MAS_AUTHORIZATION_TLS_KEY_FILE: paths.serverKey,
    IDENTITY_MAS_AUTHORIZATION_TLS_CERT_FILE: paths.serverCert,
    IDENTITY_MAS_AUTHORIZATION_TLS_CLIENT_CA_FILE: paths.clientCa,
    IDENTITY_MAS_AUTHORIZATION_MAS_PUBLIC_KEY_FILE: paths.masPublic,
  };

  try {
    await chmod(paths.serverKey, 0o640);
    await assert.rejects(createDiiMasAuthorizationTrustProvider({ env, client }), /must not be accessible by group or other users/);
    await chmod(paths.serverKey, 0o600);
    const provider = await createDiiMasAuthorizationTrustProvider({ env, client });
    assert.equal(provider.tlsOptions.minVersion, 'TLSv1.2');
    assert.equal(provider.tlsOptions.requestCert, true);
    assert.equal(provider.tlsOptions.rejectUnauthorized, true);

    const transport = await provider.authenticateTransport({
      transport: {
        encrypted: true, authorized: true,
        peerCertificate: {
          fingerprint256: fingerprint,
          subjectaltname: 'URI:' + san,
          valid_from: new Date(Date.now() - 60_000).toUTCString(),
          valid_to: new Date(Date.now() + 86_400_000).toUTCString(),
        },
      },
    });
    assert.equal(provider.validatePeerIdentity(transport.peerIdentity, transport.tenantContext), true);
    assert.equal(provider.validatePeerIdentity(transport.peerIdentity, { tenantId: 'other-tenant' }), false);
    assert.equal(provider.validateRequestTarget({
      method: 'POST', requestTarget: '/v1/mas/authorization/decision',
      headers: { host: 'dii.internal.metadusk.example:9443' },
    }, transport.tenantContext), true);
    assert.equal(provider.validateRequestTarget({
      method: 'POST', requestTarget: '/v1/mas/authorization/decision',
      headers: { host: 'attacker.example' },
    }, transport.tenantContext), false);

    const masSigningBytes = Buffer.from('RFC9421 MAS request signing input');
    const masSignature = signEd25519(null, masSigningBytes, masKeys.privateKey);
    const trustedKey = provider.resolveTrustedKey({
      keyId: 'mas-ed25519-2026-01', algorithm: 'ed25519',
      peerIdentity: transport.peerIdentity, tenantContext: transport.tenantContext,
    });
    assert.ok(trustedKey);
    assert.equal(await provider.verifySignature({
      key: trustedKey, signature: masSignature, signingString: masSigningBytes,
      algorithm: 'ed25519', keyId: 'mas-ed25519-2026-01',
      peerIdentity: transport.peerIdentity, tenantContext: transport.tenantContext,
    }), true);
    assert.equal(provider.resolveTrustedKey({
      keyId: 'unknown', algorithm: 'ed25519',
      peerIdentity: transport.peerIdentity, tenantContext: transport.tenantContext,
    }), null);

    const current = provider.now();
    const currentSeconds = Math.floor(current.getTime() / 1000);
    assert.equal(provider.validateFreshness({
      created: currentSeconds, expires: currentSeconds + 30, now: current,
    }), true);
    assert.equal(provider.validateFreshness({
      created: currentSeconds - 120, expires: currentSeconds + 30, now: current,
    }), false);

    const decisionWindow = provider.createDecisionWindow({ now: current });
    assert.equal(Date.parse(decisionWindow.expiresAt) - Date.parse(decisionWindow.evaluatedAt), 30_000);

    const responseSigning = await provider.resolveResponseSigning({});
    assert.equal(responseSigning.keyId, 'dii-mas-response-ed25519-v1');
    const responseBytes = Buffer.from('RFC9421 DII response signing input');
    const responseSignature = await responseSigning.signer(responseBytes);
    assert.equal(responseSignature.byteLength, 64);
    assert.equal(verifyEd25519(null, responseBytes, kmsKeys.publicKey, responseSignature), true);
    assert.equal(await provider.healthCheck(), true);
    await provider.close();
    assert.equal(await provider.healthCheck(), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production MAS trust provider refuses missing trust configuration', async () => {
  await assert.rejects(
    createDiiMasAuthorizationTrustProvider({ env: { AWS_REGION: 'eu-north-1' }, client: { send: async () => ({}) } }),
    /IDENTITY_MAS_AUTHORIZATION_RESPONSE_KMS_KEY_ID is required/,
  );
});
