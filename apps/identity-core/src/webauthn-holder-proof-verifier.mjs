import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';

function invalid() {
  return Object.assign(new Error('WebAuthn holder assertion is invalid.'), {
    code: 'WEBAUTHN_HOLDER_ASSERTION_INVALID',
  });
}

function decodeBase64Url(value, label, maxBytes) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > Math.ceil(maxBytes * 4 / 3) + 4) {
    throw invalid();
  }
  const bytes = Buffer.from(value, 'base64url');
  if (!bytes.length || bytes.length > maxBytes || bytes.toString('base64url') !== value) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

function parseClientData(bytes, challenge, expectedOrigin) {
  let value;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw invalid();
  }
  if (!value || value.type !== 'webauthn.get' || value.challenge !== challenge ||
      value.origin !== expectedOrigin || value.crossOrigin === true ||
      Object.hasOwn(value, 'topOrigin')) {
    throw invalid();
  }
  return value;
}

/**
 * Verifies the cryptographic WebAuthn assertion. Credential counters and
 * challenge consumption must still be committed atomically by the authority.
 */
export function createWebAuthnHolderProofVerifier() {
  return Object.freeze({
    async verifyAssertion({
      assertion, challenge, credentialPublicJwk, expectedOrigin, expectedRpId,
      requireUserVerification = true,
    }) {
      let clientDataJSON, authenticatorData, signature;
      try {
        if (!assertion || typeof assertion !== 'object' || Array.isArray(assertion)) throw invalid();
        const response = assertion.response;
        clientDataJSON = decodeBase64Url(response?.clientDataJSON, 'clientDataJSON', 8192);
        authenticatorData = decodeBase64Url(response?.authenticatorData, 'authenticatorData', 8192);
        signature = decodeBase64Url(response?.signature, 'signature', 1024);
        if (typeof expectedOrigin !== 'string' || !expectedOrigin.startsWith('https://') ||
            typeof expectedRpId !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(expectedRpId) ||
            !credentialPublicJwk || !['OKP', 'EC'].includes(credentialPublicJwk.kty)) {
          throw invalid();
        }
        parseClientData(clientDataJSON, challenge, expectedOrigin);
        if (authenticatorData.length < 37) throw invalid();
        const expectedRpIdHash = createHash('sha256').update(expectedRpId, 'utf8').digest();
        const actualRpIdHash = authenticatorData.subarray(0, 32);
        if (!actualRpIdHash.equals(expectedRpIdHash)) throw invalid();
        const flags = authenticatorData[32];
        const userPresent = (flags & 0x01) !== 0;
        const userVerified = (flags & 0x04) !== 0;
        if (!userPresent || (requireUserVerification && !userVerified)) throw invalid();
        // Reject reserved flag bits and attested-credential data in an assertion.
        if ((flags & 0x22) !== 0) throw invalid();
        const signCount = authenticatorData.readUInt32BE(33);
        const clientDataHash = createHash('sha256').update(clientDataJSON).digest();
        const signedBytes = Buffer.concat([authenticatorData, clientDataHash]);
        let publicKey;
        try {
          publicKey = createPublicKey({ key: credentialPublicJwk, format: 'jwk' });
        } catch {
          throw invalid();
        }
        const algorithm = credentialPublicJwk.kty === 'OKP' && credentialPublicJwk.crv === 'Ed25519'
          ? null
          : 'sha256';
        const verified = verifySignature(algorithm, signedBytes, publicKey, signature);
        signedBytes.fill(0);
        clientDataHash.fill(0);
        if (!verified) throw invalid();
        return Object.freeze({
          verified: true,
          signCount,
          userPresent,
          userVerified,
          rpId: expectedRpId,
        });
      } catch {
        throw invalid();
      } finally {
        clientDataJSON?.fill(0);
        authenticatorData?.fill(0);
        signature?.fill(0);
      }
    },
  });
}

export default createWebAuthnHolderProofVerifier;
