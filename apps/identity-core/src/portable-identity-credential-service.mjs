import { randomUUID, createPublicKey, createHash, verify as verifySignature } from 'node:crypto';
import { verifyPortableAuditMerkleInclusion } from './portable-audit-merkle-proof.mjs';
import {
  assertPortableIdentityCredentialAuthority,
} from './portable-identity-credential-authority-contract.mjs';

const DEFAULT_CREDENTIAL_TTL_SECONDS = 30 * 24 * 60 * 60;
const MAX_CREDENTIAL_TTL_SECONDS = 365 * 24 * 60 * 60;
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SUBJECT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,255}$/;

function fail(message, code) {
  return Object.assign(new Error(message), { code });
}


function validReceipt(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value) &&
    typeof value.receiptId === 'string' && value.receiptId.length > 0 && value.receiptId.length <= 256 &&
    typeof value.integrityProof === 'string' && value.integrityProof.length > 0 && value.integrityProof.length <= 4096 &&
    Number.isFinite(value.createdAt) && value.createdAt > 0);
}

function publicHolderJwk(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !['kty', 'crv', 'x', 'y', 'use', 'alg', 'kid'].includes(key))) {
    throw fail('A public holder key is required.', 'PORTABLE_HOLDER_KEY_INVALID');
  }
  let jwk;
  if (value.kty === 'OKP' && value.crv === 'Ed25519' &&
      typeof value.x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.x) &&
      value.y === undefined) {
    jwk = { kty: 'OKP', crv: 'Ed25519', x: value.x };
  } else if (value.kty === 'EC' && value.crv === 'P-256' &&
      typeof value.x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.x) &&
      typeof value.y === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.y)) {
    jwk = { kty: 'EC', crv: 'P-256', x: value.x, y: value.y };
  } else {
    throw fail('Only public Ed25519 or P-256 holder keys are supported.', 'PORTABLE_HOLDER_KEY_INVALID');
  }
  try {
    createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    throw fail('The holder public key is not a valid supported JWK.', 'PORTABLE_HOLDER_KEY_INVALID');
  }
  return Object.freeze(jwk);
}

function auditProofPayload({ version, keyId, tenantId, receiptId, digest, issuedAt }) {
  return JSON.stringify([version, keyId, tenantId, receiptId, digest, issuedAt]);
}
function auditProofJwsSigningInput(proof) {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: proof.keyId })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    version: proof.version, keyId: proof.keyId, tenantId: proof.tenantId,
    receiptId: proof.receiptId, digest: proof.digest, issuedAt: proof.issuedAt,
  })).toString('base64url');
  return header + '.' + claims;
}

function trustedAuditKeys(value) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError('At least one explicitly trusted DII audit-verification key is required.');
  }
  const keys = new Map();
  for (const entry of value) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
        typeof entry.keyId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(entry.keyId) ||
        !entry.publicJwk || entry.publicJwk.kty !== 'OKP' || entry.publicJwk.crv !== 'Ed25519' ||
        typeof entry.publicJwk.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(entry.publicJwk.x) ||
        Object.keys(entry.publicJwk).some(key => !['kty', 'crv', 'x', 'kid', 'use', 'alg'].includes(key)) ||
        keys.has(entry.keyId)) {
      throw new TypeError('DII audit-verification keys must be unique, public Ed25519 JWKs with explicit key IDs.');
    }
    try {
      keys.set(entry.keyId, createPublicKey({ key: entry.publicJwk, format: 'jwk' }));
    } catch {
      throw new TypeError('A configured DII audit-verification public key is invalid.');
    }
  }
  return keys;
}

function verifyAuditProof(proof, trustedKeys, { tenantId, receiptId, now }) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) ||
      proof.version !== 1 || proof.tenantId !== tenantId || proof.receiptId !== receiptId ||
      typeof proof.keyId !== 'string' || typeof proof.digest !== 'string' ||
      !/^[a-f0-9]{64}$/i.test(proof.digest) ||
      !Number.isSafeInteger(proof.issuedAt) || proof.issuedAt < 1 || proof.issuedAt > now + 30 ||
      typeof proof.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof.signature)) return null;
  const publicKey = trustedKeys.get(proof.keyId);
  if (!publicKey) return null;
  try {
    const signature = Buffer.from(proof.signature, 'base64url');
    const rawValid = verifySignature(null, Buffer.from(auditProofPayload(proof), 'utf8'), publicKey, signature);
    const jwsValid = verifySignature(null, Buffer.from(auditProofJwsSigningInput(proof), 'utf8'), publicKey, signature);
    signature.fill(0);
    return rawValid || jwsValid ? Object.freeze({
      version: 1,
      keyId: proof.keyId,
      tenantId: proof.tenantId,
      receiptId: proof.receiptId,
      digest: proof.digest,
      issuedAt: proof.issuedAt,
    }) : null;
  } catch {
    return null;
  }
}

function validIdempotencyKey(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._:-]{8,128}$/.test(value);
}

function stableUuid(value) {
  const bytes = createHash('sha256').update(value, 'utf8').digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' +
    hex.slice(16, 20) + '-' + hex.slice(20);
}

export function createPortableIdentityCredentialService({
  signingKeyStore,
  authority,
  proofingVerifier,
  holderProofVerifier,
  auditVerificationKeys,
  auditCheckpointWitness,
  issuer,
  audience,
  expectedOrigins,
  rpId,
  credentialTtlSeconds = DEFAULT_CREDENTIAL_TTL_SECONDS,
  clock = () => Date.now(),
}) {
  if (!signingKeyStore || typeof signingKeyStore.signClaims !== 'function' ||
      typeof signingKeyStore.verifyToken !== 'function') {
    throw new TypeError('A managed DII signing-key store is required.');
  }
  assertPortableIdentityCredentialAuthority(authority, { requireProductionGuarantees: true });
  const trustedAuditVerificationKeys = trustedAuditKeys(auditVerificationKeys);
  if (!proofingVerifier || typeof proofingVerifier.verify !== 'function') {
    throw new TypeError('An approved external proofing verifier is required.');
  }
  if (!holderProofVerifier || typeof holderProofVerifier.verifyAssertion !== 'function') {
    throw new TypeError('A WebAuthn/passkey holder-proof verifier is required.');
  }
  const allowedOrigins = Array.isArray(expectedOrigins) ? [...new Set(expectedOrigins)] : [];
  if (allowedOrigins.length !== 1 || allowedOrigins.some(origin => {
    try {
      const url = new URL(origin);
      return url.protocol !== 'https:' || url.origin !== origin || url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
        (url.hostname !== rpId && !url.hostname.endsWith('.' + rpId));
    } catch { return true; }
  }) || typeof rpId !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(rpId)) {
    throw new TypeError('Exactly one HTTPS WebAuthn origin and a matching relying-party ID must be configured by the service operator.');
  }
  if (typeof issuer !== 'string' || !issuer.startsWith('https://') ||
      typeof audience !== 'string' || !audience.trim() ||
      !Number.isInteger(credentialTtlSeconds) || credentialTtlSeconds < 60 ||
      credentialTtlSeconds > MAX_CREDENTIAL_TTL_SECONDS || typeof clock !== 'function') {
    throw new TypeError('Issuer, audience, credential lifetime and clock configuration are invalid.');
  }

  const nowSeconds = () => Math.floor(clock() / 1000);

  async function verifyProofing({ tenantId, proofingReference }) {
    if (typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
        typeof proofingReference !== 'string' || !REFERENCE.test(proofingReference)) {
      throw fail('Tenant and approved proofing reference are required.', 'PORTABLE_PROOFING_REFERENCE_INVALID');
    }
    let result;
    try {
      result = await proofingVerifier.verify({ tenantId, proofingReference });
    } catch {
      throw fail('External identity proofing is unavailable.', 'PORTABLE_PROOFING_UNAVAILABLE');
    }
    if (!result || result.verified !== true ||
        typeof result.subject !== 'string' || !SUBJECT.test(result.subject) ||
        typeof result.assuranceLevel !== 'string' || !/^[A-Za-z0-9._:-]{1,64}$/.test(result.assuranceLevel) ||
        result.tenantId !== tenantId || !Number.isFinite(result.verifiedAt) ||
        result.verifiedAt <= 0 || result.verifiedAt > clock() + 30_000) {
      throw fail('The external proofing result is not verified or does not meet the credential contract.',
        'PORTABLE_PROOFING_NOT_VERIFIED');
    }
    return Object.freeze({
      subject: result.subject,
      assuranceLevel: result.assuranceLevel,
      verifiedAt: result.verifiedAt,
    });
  }

  function credentialClaims(token, { tenantId, allowExpired = false } = {}) {
    let claims;
    try {
      claims = signingKeyStore.verifyToken(token);
    } catch {
      claims = null;
    }
    const now = nowSeconds();
    if (!claims || claims.iss !== issuer || claims.aud !== audience ||
        claims.credential_type !== 'portable-identity' ||
        typeof claims.sub !== 'string' || !SUBJECT.test(claims.sub) ||
        typeof claims.tenant_id !== 'string' || !TENANT.test(claims.tenant_id) ||
        (tenantId !== undefined && claims.tenant_id !== tenantId) ||
        typeof claims.credential_id !== 'string' || !/^[0-9a-f-]{36}$/i.test(claims.credential_id) ||
        typeof claims.jti !== 'string' || !/^[0-9a-f-]{36}$/i.test(claims.jti) ||
        !Number.isInteger(claims.iat) || !Number.isInteger(claims.nbf) ||
        !Number.isInteger(claims.exp) || claims.exp <= claims.iat ||
        claims.exp - claims.iat > credentialTtlSeconds ||
        (!allowExpired && claims.exp <= now) ||
        claims.nbf > now || claims.iat > now + 30 ||
        !Number.isInteger(claims.status_version) || claims.status_version < 1 ||
        typeof claims.assurance_level !== 'string' ||
        typeof claims.proofing_reference !== 'string' || !REFERENCE.test(claims.proofing_reference) ||
        !Number.isInteger(claims.proofed_at) ||
        !claims.cnf || typeof claims.cnf !== 'object' || !claims.cnf.jwk) {
      throw fail('Portable identity credential is invalid, expired or not intended for this tenant.',
        'PORTABLE_CREDENTIAL_INVALID');
    }
    const holderJwk = publicHolderJwk(claims.cnf.jwk);
    return Object.freeze({ ...claims, cnf: Object.freeze({ jwk: holderJwk }) });
  }

  async function credentialStatus(claims, allowedStatuses = ['active']) {
    let status;
    try {
      status = await authority.getCredentialStatus({
        tenantId: claims.tenant_id,
        credentialId: claims.credential_id,
      });
    } catch {
      throw fail('Credential status authority is unavailable; verification fails closed.',
        'PORTABLE_CREDENTIAL_STATUS_UNAVAILABLE');
    }
    if (!status || !allowedStatuses.includes(status.status) ||
        status.statusVersion !== claims.status_version) {
      throw fail('Portable identity credential is not active or its status version is stale.',
        'PORTABLE_CREDENTIAL_NOT_ACTIVE');
    }
    return status;
  }

  async function signCredential({
    tenantId, subject, credentialId, holderJwk, proofingReference,
    assuranceLevel, verifiedAt, statusVersion,
  }) {
    const issuedAt = nowSeconds();
    const claims = {
      iss: issuer,
      sub: subject,
      aud: audience,
      iat: issuedAt,
      nbf: issuedAt,
      exp: issuedAt + credentialTtlSeconds,
      jti: randomUUID(),
      tenant_id: tenantId,
      credential_id: credentialId,
      credential_type: 'portable-identity',
      assurance_level: assuranceLevel,
      proofing_reference: proofingReference,
      proofed_at: Math.floor(verifiedAt / 1000),
      status_version: statusVersion,
      cnf: { jwk: holderJwk },
    };
    return signingKeyStore.signClaims(claims);
  }

  async function issueCredential({
    tenantId,
    proofingReference,
    holderPublicJwk,
    idempotencyKey,
  }) {
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    const holderJwk = publicHolderJwk(holderPublicJwk);
    const proofing = await verifyProofing({ tenantId, proofingReference });
    const credentialId = stableUuid('dii-portable-credential:' + tenantId + ':' + idempotencyKey);
    try {
      const record = await authority.registerCredential({
        tenantId,
        subject: proofing.subject,
        credentialId,
        holderPublicJwk: holderJwk,
        proofingReference,
        assuranceLevel: proofing.assuranceLevel,
        verifiedAt: proofing.verifiedAt,
        idempotencyKey,
      });
      if (!record || record.credentialId !== credentialId ||
          record.subject !== proofing.subject || record.status !== 'active' ||
          !Number.isInteger(record.statusVersion) || record.statusVersion < 1 ||
          !validReceipt(record.auditReceipt)) {
        throw fail('Credential authority returned an invalid registration result.',
          'PORTABLE_CREDENTIAL_REGISTRATION_INVALID');
      }
      let credential;
      try {
        credential = await signCredential({
          tenantId, subject: proofing.subject, credentialId, holderJwk,
          proofingReference, assuranceLevel: proofing.assuranceLevel,
          verifiedAt: proofing.verifiedAt, statusVersion: record.statusVersion,
        });
      } catch {
        let revoked = false;
        try {
          const abort = await authority.revokeCredential({
            tenantId,
            credentialId,
            reason: 'issuer-signing-failed',
            expectedStatusVersion: record.statusVersion,
            idempotencyKey: 'issue-abort:' + idempotencyKey,
          });
          revoked = abort?.status === 'revoked' &&
            abort.previousStatusVersion === record.statusVersion &&
            abort.sessionsRevoked === true &&
            Number.isInteger(abort.statusVersion) && abort.statusVersion > record.statusVersion &&
            validReceipt(abort.auditReceipt);
        } catch {
          revoked = false;
        }
        throw fail(
          revoked
            ? 'Credential signing failed; the newly registered credential was revoked.'
            : 'Credential signing failed and the registered credential could not be safely revoked.',
          revoked ? 'PORTABLE_CREDENTIAL_ISSUANCE_FAILED' : 'PORTABLE_CREDENTIAL_ISSUANCE_ORPHANED',
        );
      }
      return Object.freeze({
        credential,
        credentialId,
        subject: proofing.subject,
        expiresAt: nowSeconds() + credentialTtlSeconds,
        auditReceipt: record.auditReceipt,
      });
    } catch (error) {
      if (error?.code?.startsWith('PORTABLE_')) throw error;
      throw fail('Portable credential issuance failed; no credential was returned.',
        'PORTABLE_CREDENTIAL_ISSUANCE_FAILED');
    }
  }

  async function createHolderChallenge({ credential, tenantId, purpose = 'authenticate' }) {
    if (!['authenticate', 'session-refresh', 'sensitive-operation'].includes(purpose)) {
      throw fail('Holder challenge purpose is invalid.', 'PORTABLE_CHALLENGE_PURPOSE_INVALID');
    }
    const claims = credentialClaims(credential, { tenantId, allowExpired: purpose === 'sensitive-operation' });
    await credentialStatus(claims, purpose === 'sensitive-operation' ? ['active', 'suspended'] : ['active']);
    let challenge;
    try {
      challenge = await authority.createHolderChallenge({
        tenantId: claims.tenant_id,
        credentialId: claims.credential_id,
        audience,
        purpose,
        expectedStatusVersion: claims.status_version,
        allowedStatuses: purpose === 'sensitive-operation' ? ['active', 'suspended'] : ['active'],
        allowedOrigins,
        rpId,
        idempotencyKey: randomUUID(),
      });
    } catch {
      throw fail('The external challenge authority is unavailable.', 'PORTABLE_CHALLENGE_UNAVAILABLE');
    }
    const now = nowSeconds();
    if (!challenge || typeof challenge.challengeId !== 'string' ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(challenge.challengeId) ||
        typeof challenge.challenge !== 'string' ||
        !/^[A-Za-z0-9_-]{32,256}$/.test(challenge.challenge) ||
        !Number.isInteger(challenge.expiresAt) ||
        challenge.expiresAt <= now || challenge.expiresAt > now + 300) {
      throw fail('The external authority returned an invalid or expired holder challenge.',
        'PORTABLE_CHALLENGE_INVALID');
    }
    return Object.freeze({
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      expiresAt: challenge.expiresAt,
      credentialId: claims.credential_id,
      audience,
      purpose,
    });
  }

  async function proveHolder({
    claims, challengeId, challenge, assertion,
    allowedStatuses = ['active'], auditEvent = 'credential.presented',
  }) {
    await credentialStatus(claims, allowedStatuses);
    if (typeof challengeId !== 'string' || challengeId.length < 8 ||
        typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{32,256}$/.test(challenge)) {
      throw fail('A valid single-use holder challenge is required.', 'PORTABLE_CHALLENGE_INVALID');
    }
    let proofValid = false;
    let proofResult = null;
    try {
      proofResult = await holderProofVerifier.verifyAssertion({
        assertion,
        challenge,
        credentialPublicJwk: claims.cnf.jwk,
        expectedOrigin: allowedOrigins[0],
        expectedRpId: rpId,
        requireUserVerification: true,
      });
      proofValid = proofResult?.verified === true &&
        proofResult.userPresent === true && proofResult.userVerified === true &&
        proofResult.rpId === rpId &&
        Number.isInteger(proofResult.signCount) && proofResult.signCount >= 0;
    } catch {
      proofValid = false;
    }
    if (!proofValid) {
      throw fail('Holder proof-of-possession failed.', 'PORTABLE_HOLDER_PROOF_INVALID');
    }
    let consumed;
    try {
      consumed = await authority.consumeHolderChallenge({
        tenantId: claims.tenant_id,
        credentialId: claims.credential_id,
        challengeId,
        challenge,
        expectedStatusVersion: claims.status_version,
        allowedStatuses,
        allowedOrigins,
        rpId,
        auditEvent,
        authenticatorSignCount: proofResult.signCount,
        idempotencyKey: randomUUID(),
      });
    } catch {
      throw fail('The challenge-consumption authority is unavailable.',
        'PORTABLE_CHALLENGE_CONSUMPTION_UNAVAILABLE');
    }
    if (!consumed || consumed.consumed !== true) {
      throw fail('Holder challenge was already consumed, expired or mismatched.',
        'PORTABLE_CHALLENGE_REPLAY');
    }
    const counterMode = consumed.authenticatorCounterMode;
    if (consumed.authenticatorCredentialBound !== true ||
        consumed.authenticatorCounterAccepted !== true ||
        !['monotonic', 'zero-counter'].includes(counterMode) ||
        (proofResult.signCount > 0 && counterMode !== 'monotonic') ||
        (proofResult.signCount === 0 && counterMode !== 'zero-counter')) {
      throw fail('The authority did not attest atomic authenticator binding and counter enforcement.',
        'PORTABLE_AUTHENTICATOR_COUNTER_UNVERIFIED');
    }
    if (!validReceipt(consumed.auditReceipt)) {
      throw fail('Challenge consumption did not return its atomic audit receipt.',
        'PORTABLE_AUDIT_RECEIPT_INVALID');
    }
    return consumed.auditReceipt;
  }

  async function verifyPresentation({
    credential, tenantId, challengeId, challenge, assertion,
  }) {
    const claims = credentialClaims(credential, { tenantId });
    const auditReceipt = await proveHolder({
      claims, challengeId, challenge, assertion,
      allowedStatuses: ['active'],
      auditEvent: 'credential.presented',
    });
    return Object.freeze({
      subject: claims.sub,
      tenantId: claims.tenant_id,
      credentialId: claims.credential_id,
      assuranceLevel: claims.assurance_level,
      proofingReference: claims.proofing_reference,
      verifiedAt: nowSeconds(),
      auditReceipt,
    });
  }

  async function revokeCredential({
    credential, tenantId, challengeId, challenge, assertion,
    reason, idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    const credentialId = claims.credential_id;
    if (!validIdempotencyKey(idempotencyKey) ||
        typeof reason !== 'string' || !/^[A-Za-z0-9._:-]{1,64}$/.test(reason)) {
      throw fail('Credential revocation request is invalid.', 'PORTABLE_REVOCATION_REQUEST_INVALID');
    }
    const proofAuditReceipt = await proveHolder({
      claims, challengeId, challenge, assertion,
      allowedStatuses: ['active', 'suspended'],
      auditEvent: 'credential.revocation-authorized',
    });
    let result;
    try {
      result = await authority.revokeCredential({
        tenantId, credentialId, reason,
        expectedStatusVersion: claims.status_version,
        idempotencyKey,
      });
      if (!result || result.status !== 'revoked' ||
          result.previousStatusVersion !== claims.status_version ||
          result.sessionsRevoked !== true || !Number.isInteger(result.statusVersion) ||
          result.statusVersion <= claims.status_version || !validReceipt(result.auditReceipt)) {
        throw new Error('invalid atomic revocation result');
      }
    } catch {
      throw fail('Credential revocation or session invalidation did not complete.',
        'PORTABLE_REVOCATION_FAILED');
    }
    return Object.freeze({
      status: 'revoked',
      statusVersion: result.statusVersion,
      proofAuditReceipt,
      auditReceipt: result.auditReceipt,
    });
  }

  async function recoverCredential({
    previousCredential,
    proofingReference,
    newHolderPublicJwk,
    idempotencyKey,
  }) {
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    const previous = credentialClaims(previousCredential, { allowExpired: true });
    const proofing = await verifyProofing({
      tenantId: previous.tenant_id,
      proofingReference,
    });
    if (proofing.subject !== previous.sub) {
      throw fail('Recovery proofing did not establish the same identity subject.',
        'PORTABLE_RECOVERY_SUBJECT_MISMATCH');
    }
    const holderJwk = publicHolderJwk(newHolderPublicJwk);
    const newCredentialId = stableUuid('dii-portable-recovery:' + previous.tenant_id + ':' + idempotencyKey);
    if (JSON.stringify(holderJwk) === JSON.stringify(previous.cnf.jwk)) {
      throw fail('Recovery must bind a different holder key.', 'PORTABLE_RECOVERY_KEY_NOT_ROTATED');
    }
    let recovered;
    try {
      recovered = await authority.recoverCredential({
        tenantId: previous.tenant_id,
        previousCredentialId: previous.credential_id,
        expectedPreviousStatusVersion: previous.status_version,
        newCredentialId,
        subject: previous.sub,
        newHolderPublicJwk: holderJwk,
        proofingReference,
        assuranceLevel: proofing.assuranceLevel,
        verifiedAt: proofing.verifiedAt,
        idempotencyKey,
      });
      if (!recovered || recovered.credentialId !== newCredentialId ||
          recovered.subject !== previous.sub || recovered.status !== 'active' ||
          recovered.previousCredentialStatus !== 'revoked' ||
          recovered.previousStatusVersion !== previous.status_version ||
          recovered.previousSessionsRevoked !== true ||
          !Number.isInteger(recovered.statusVersion) || recovered.statusVersion < 1 ||
          !validReceipt(recovered.auditReceipt)) {
        throw new Error('invalid atomic recovery result');
      }
    } catch {
      throw fail('Credential recovery did not atomically replace the previous holder binding.',
        'PORTABLE_RECOVERY_FAILED');
    }
    let credential;
    try {
      credential = await signCredential({
        tenantId: previous.tenant_id,
        subject: previous.sub,
        credentialId: newCredentialId,
        holderJwk,
        proofingReference,
        assuranceLevel: proofing.assuranceLevel,
        verifiedAt: proofing.verifiedAt,
        statusVersion: recovered.statusVersion,
      });
    } catch {
      throw fail(
        'Credential recovery committed; retry with the same idempotency key to complete signing.',
        'PORTABLE_RECOVERY_SIGNING_FAILED_RETRYABLE',
      );
    }
    return Object.freeze({
      credential,
      credentialId: newCredentialId,
      auditReceipt: recovered.auditReceipt,
    });
  }

  async function exportIdentity({
    credential, tenantId, challengeId, challenge, assertion,
    idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    const proofAuditReceipt = await proveHolder({
      claims, challengeId, challenge, assertion,
      allowedStatuses: ['active', 'suspended'],
      auditEvent: 'identity.export-authorized',
    });
    let exported;
    try {
      exported = await authority.exportIdentity({
        tenantId: claims.tenant_id,
        subject: claims.sub,
        credentialId: claims.credential_id,
        idempotencyKey,
      });
    } catch {
      throw fail('The external privacy-export authority is unavailable.', 'PORTABLE_EXPORT_FAILED');
    }
    if (!exported || typeof exported.exportId !== 'string' || !exported.package ||
        !Number.isFinite(exported.createdAt) || !validReceipt(exported.auditReceipt)) {
      throw fail('The external privacy-export authority returned an invalid package.', 'PORTABLE_EXPORT_INVALID');
    }
    return Object.freeze({ ...exported, proofAuditReceipt });
  }

  async function deleteIdentity({
    credential, tenantId, challengeId, challenge, assertion,
    idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    const proofAuditReceipt = await proveHolder({
      claims, challengeId, challenge, assertion,
      allowedStatuses: ['active', 'suspended'],
      auditEvent: 'identity.delete-authorized',
    });
    let deletion;
    try {
      deletion = await authority.deleteIdentity({
        tenantId: claims.tenant_id,
        subject: claims.sub,
        credentialId: claims.credential_id,
        expectedStatusVersion: claims.status_version,
        idempotencyKey,
      });
      if (!deletion || deletion.deleted !== true || !Number.isFinite(deletion.deletedAt) ||
          deletion.previousStatusVersion !== claims.status_version ||
          deletion.sessionsRevoked !== true || !validReceipt(deletion.auditReceipt)) {
        throw new Error('invalid atomic deletion receipt');
      }
    } catch {
      throw fail('Identity deletion and session revocation did not complete.',
        'PORTABLE_DELETION_FAILED');
    }
    return Object.freeze({ ...deletion, proofAuditReceipt });
  }

  async function readAuditHistory({ tenantId, afterReceiptId = null, limit = 50 } = {}) {
    if (typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
        (afterReceiptId !== null && (typeof afterReceiptId !== 'string' || afterReceiptId.length < 1 || afterReceiptId.length > 256)) ||
        !Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw fail('Audit-history query is invalid.', 'PORTABLE_AUDIT_HISTORY_QUERY_INVALID');
    }
    let history;
    try {
      history = await authority.readAuditHistory({ tenantId, afterReceiptId, limit });
    } catch {
      throw fail('The external audit-history authority is unavailable.', 'PORTABLE_AUDIT_HISTORY_UNAVAILABLE');
    }
    if (!history || !Array.isArray(history.events) || history.events.length > limit) {
      throw fail('The external authority returned an invalid audit-history page.', 'PORTABLE_AUDIT_HISTORY_INVALID');
    }
    let previousSequence = null;
    const events = history.events.map(event => {
      if (!event || typeof event !== 'object' || Array.isArray(event) ||
          typeof event.receiptId !== 'string' || event.receiptId.length < 1 || event.receiptId.length > 256 ||
          typeof event.eventType !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(event.eventType) ||
          !Number.isInteger(event.sequence) || event.sequence < 1 ||
          (previousSequence !== null && event.sequence <= previousSequence) ||
          typeof event.digest !== 'string' || !/^[a-f0-9]{64}$/i.test(event.digest) ||
          !Number.isFinite(event.createdAt) ||
          event.tenantId !== tenantId) {
        throw fail('The external authority returned malformed, unordered or cross-tenant audit history.',
          'PORTABLE_AUDIT_HISTORY_INVALID');
      }
      previousSequence = event.sequence;
      return Object.freeze({
        receiptId: event.receiptId,
        eventType: event.eventType,
        sequence: event.sequence,
        digest: event.digest,
        createdAt: event.createdAt,
        ...(typeof event.subject === 'string' ? { subject: event.subject } : {}),
      });
    });
    if (history.nextAfterReceiptId !== undefined && history.nextAfterReceiptId !== null &&
        (typeof history.nextAfterReceiptId !== 'string' || history.nextAfterReceiptId.length > 256)) {
      throw fail('The external authority returned an invalid audit-history cursor.',
        'PORTABLE_AUDIT_HISTORY_INVALID');
    }
    return Object.freeze({
      events: Object.freeze(events),
      nextAfterReceiptId: history.nextAfterReceiptId ?? null,
    });
  }

  async function verifyAndWitnessAuditCheckpoint({ tenantId, checkpoint, consistencyPath } = {}) {
    if (!auditCheckpointWitness || typeof auditCheckpointWitness.verifyAndAdvance !== 'function') {
      throw fail('An independent durable audit checkpoint witness is not configured.',
        'PORTABLE_AUDIT_WITNESS_UNAVAILABLE');
    }
    if (typeof tenantId !== 'string' || !TENANT.test(tenantId)) {
      throw fail('Audit checkpoint tenant is invalid.', 'PORTABLE_AUDIT_VERIFICATION_INVALID');
    }
    try {
      return await auditCheckpointWitness.verifyAndAdvance({ tenantId, checkpoint, consistencyPath });
    } catch (error) {
      if (error?.code?.startsWith('PORTABLE_AUDIT_')) throw error;
      throw fail('Independent audit checkpoint witnessing failed closed.',
        'PORTABLE_AUDIT_WITNESS_UNAVAILABLE');
    }
  }

  async function verifyAuditHistory({ tenantId, receiptId } = {}) {
    if (typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
        typeof receiptId !== 'string' || receiptId.length < 1 || receiptId.length > 256) {
      throw fail('Audit-history verification request is invalid.', 'PORTABLE_AUDIT_VERIFICATION_INVALID');
    }
    let result;
    try {
      result = await authority.verifyAuditHistory({ tenantId, receiptId });
    } catch {
      throw fail('The external audit-integrity authority is unavailable.',
        'PORTABLE_AUDIT_VERIFICATION_UNAVAILABLE');
    }
    const proof = verifyAuditProof(result?.proof, trustedAuditVerificationKeys, { tenantId, receiptId, now: nowSeconds() });
    if (!proof) {
      throw fail('The authority did not provide a valid DII-trusted signature over the tenant-bound audit digest.',
        'PORTABLE_AUDIT_VERIFICATION_FAILED');
    }
    const inclusionProof = result?.inclusionProof
      ? verifyPortableAuditMerkleInclusion({
          proof: result.inclusionProof,
          publicKey: trustedAuditVerificationKeys.get(proof.keyId),
          expectedKeyId: proof.keyId,
          tenantId,
          receiptId,
          digest: proof.digest,
          nowSeconds: nowSeconds(),
        })
      : Object.freeze({ verified: false, reason: 'inclusion-proof-not-provided' });
    let witnessResult = null;
    if (inclusionProof.verified === true && result?.checkpoint &&
        Array.isArray(result.consistencyPath)) {
      try {
        witnessResult = await verifyAndWitnessAuditCheckpoint({
          tenantId,
          checkpoint: result.checkpoint,
          consistencyPath: result.consistencyPath,
        });
      } catch {
        // Preserve signature/inclusion observations while keeping append-only
        // integrity false unless the independent witness confirms the advance.
        witnessResult = null;
      }
    }
    const appendOnlyVerified = witnessResult?.verified === true &&
      witnessResult.appendOnlyVerified === true &&
      witnessResult.rollbackResistant === true &&
      witnessResult.tenantId === tenantId &&
      witnessResult.treeSize === result.checkpoint?.treeSize &&
      witnessResult.rootHash === result.checkpoint?.rootHash;
    return Object.freeze({
      verified: true,
      signatureVerified: true,
      inclusionVerified: inclusionProof.verified === true,
      inclusionProof,
      tenantBound: true,
      appendOnly: appendOnlyVerified,
      appendOnlyVerified,
      rollbackResistant: appendOnlyVerified,
      witnessedCheckpoint: appendOnlyVerified ? Object.freeze({
        treeSize: witnessResult.treeSize,
        rootHash: witnessResult.rootHash,
      }) : null,
      receiptId: proof.receiptId,
      digest: proof.digest,
      proof,
    });
  }

  return Object.freeze({
    issueCredential,
    createHolderChallenge,
    verifyPresentation,
    revokeCredential,
    recoverCredential,
    exportIdentity,
    deleteIdentity,
    readAuditHistory,
    verifyAuditHistory,
    verifyAndWitnessAuditCheckpoint,
  });
}
