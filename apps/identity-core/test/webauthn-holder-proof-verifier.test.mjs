import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createWebAuthnHolderProofVerifier } from '../src/webauthn-holder-proof-verifier.mjs';

function b64(value) { return Buffer.from(value).toString('base64url'); }

function assertionFixture() {
  const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  const challenge = b64(Buffer.from('a'.repeat(32)));
  const origin = 'https://login.example.test';
  const rpId = 'example.test';
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get', challenge, origin, crossOrigin: false,
  }));
  const authenticatorData = Buffer.alloc(37);
  createHash('sha256').update(rpId).digest().copy(authenticatorData, 0);
  authenticatorData[32] = 0x05; // user presence + user verification
  authenticatorData.writeUInt32BE(7, 33);
  const signedBytes = Buffer.concat([
    authenticatorData,
    createHash('sha256').update(clientDataJSON).digest(),
  ]);
  const signature = sign('sha256', signedBytes, pair.privateKey);
  return {
    publicJwk, challenge, origin, rpId,
    assertion: { response: {
      clientDataJSON: b64(clientDataJSON),
      authenticatorData: b64(authenticatorData),
      signature: b64(signature),
    } },
  };
}

test('verifies a cryptographic WebAuthn assertion and returns its counter', async () => {
  const fx = assertionFixture();
  const verifier = createWebAuthnHolderProofVerifier();
  const result = await verifier.verifyAssertion({
    assertion: fx.assertion,
    challenge: fx.challenge,
    credentialPublicJwk: fx.publicJwk,
    expectedOrigin: fx.origin,
    expectedRpId: fx.rpId,
    requireUserVerification: true,
  });
  assert.equal(result.verified, true);
  assert.equal(result.signCount, 7);
  assert.equal(result.userVerified, true);
});

test('rejects wrong challenge, origin, RP ID, and missing user verification', async () => {
  const fx = assertionFixture();
  const verifier = createWebAuthnHolderProofVerifier();
  const input = {
    assertion: fx.assertion, challenge: fx.challenge,
    credentialPublicJwk: fx.publicJwk,
    expectedOrigin: fx.origin, expectedRpId: fx.rpId,
    requireUserVerification: true,
  };
  await assert.rejects(() => verifier.verifyAssertion({ ...input, challenge: 'wrong' }),
    { code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID' });
  await assert.rejects(() => verifier.verifyAssertion({ ...input, expectedOrigin: 'https://evil.example' }),
    { code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID' });
  await assert.rejects(() => verifier.verifyAssertion({ ...input, expectedRpId: 'evil.example' }),
    { code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID' });
  const noUv = Buffer.from(fx.assertion.response.authenticatorData, 'base64url');
  noUv[32] = 0x01;
  await assert.rejects(() => verifier.verifyAssertion({
    ...input,
    assertion: { response: { ...fx.assertion.response, authenticatorData: b64(noUv) } },
  }), { code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID' });
});

test('rejects tampered authenticator data and signatures', async () => {
  const fx = assertionFixture();
  const verifier = createWebAuthnHolderProofVerifier();
  const tampered = Buffer.from(fx.assertion.response.authenticatorData, 'base64url');
  tampered[33] ^= 1;
  await assert.rejects(() => verifier.verifyAssertion({
    assertion: { response: { ...fx.assertion.response, authenticatorData: b64(tampered) } },
    challenge: fx.challenge, credentialPublicJwk: fx.publicJwk,
    expectedOrigin: fx.origin, expectedRpId: fx.rpId,
  }), { code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID' });
});
