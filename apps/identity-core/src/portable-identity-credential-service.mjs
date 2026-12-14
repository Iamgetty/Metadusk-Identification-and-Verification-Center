import { randomUUID, createPublicKey, createHash } from 'node:crypto';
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

function validReceipt(receipt) {
  return Boolean(receipt && typeof receipt === 'object' && !Array.isArray(receipt) &&
    typeof receipt.receiptId === 'string' && receipt.receiptId.length > 0 &&
    typeof receipt.integrityProof === 'string' && receipt.integrityProof.length > 0 &&
    Number.isFinite(receipt.createdAt));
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
  issuer,
  audience,
  credentialTtlSeconds = DEFAULT_CREDENTIAL_TTL_SECONDS,
  clock = () => Date.now(),
}) {
  if (!signingKeyStore || typeof signingKeyStore.signClaims !== 'function' ||
      typeof signingKeyStore.verifyToken !== 'function') {
    throw new TypeError('A managed DII signing-key store is required.');
  }
  assertPortableIdentityCredentialAuthority(authority, { requireProductionGuarantees: true });
  if (!proofingVerifier || typeof proofingVerifier.verify !== 'function') {
    throw new TypeError('An approved external proofing verifier is required.');
  }
  if (!holderProofVerifier || typeof holderProofVerifier.verifyAssertion !== 'function') {
    throw new TypeError('A WebAuthn/passkey holder-proof verifier is required.');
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
        !Number.isFinite(result.verifiedAt)) {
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

  async function appendAudit({ tenantId, credentialId, eventType, idempotencyKey, occurredAt }) {
    let receipt;
    try {
      receipt = await authority.appendAuditEvent({
        tenantId, credentialId, eventType, idempotencyKey, occurredAt,
      });
    } catch {
      throw fail('The external append-only audit authority is unavailable.',
        'PORTABLE_AUDIT_UNAVAILABLE');
    }
    if (!validReceipt(receipt)) {
      throw fail('The audit authority did not return an integrity-protected receipt.',
        'PORTABLE_AUDIT_RECEIPT_INVALID');
    }
    return receipt;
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
          !Number.isInteger(record.statusVersion) || record.statusVersion < 1) {
        throw fail('Credential authority returned an invalid registration result.',
          'PORTABLE_CREDENTIAL_REGISTRATION_INVALID');
      }
      const credential = await signCredential({
        tenantId, subject: proofing.subject, credentialId, holderJwk,
        proofingReference, assuranceLevel: proofing.assuranceLevel,
        verifiedAt: proofing.verifiedAt, statusVersion: record.statusVersion,
      });
      const auditReceipt = await appendAudit({
        tenantId, credentialId, eventType: 'credential.issued',
        idempotencyKey: idempotencyKey + ':audit', occurredAt: nowSeconds(),
      });
      return Object.freeze({
        credential,
        credentialId,
        subject: proofing.subject,
        expiresAt: nowSeconds() + credentialTtlSeconds,
        auditReceipt,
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
        idempotencyKey: randomUUID(),
      });
    } catch {
      throw fail('The external challenge authority is unavailable.', 'PORTABLE_CHALLENGE_UNAVAILABLE');
    }
    const now = nowSeconds();
    if (!challenge || typeof challenge.challengeId !== 'string' ||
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
    claims, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
    allowedStatuses = ['active'], auditEvent = 'credential.presented',
  }) {
    await credentialStatus(claims, allowedStatuses);
    if (typeof challengeId !== 'string' || challengeId.length < 8 ||
        typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{32,256}$/.test(challenge)) {
      throw fail('A valid single-use holder challenge is required.', 'PORTABLE_CHALLENGE_INVALID');
    }
    let proofValid = false;
    try {
      proofValid = await holderProofVerifier.verifyAssertion({
        assertion,
        challenge,
        credentialPublicJwk: claims.cnf.jwk,
        expectedOrigin,
        expectedRpId,
        requireUserVerification: true,
      }) === true;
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
    return appendAudit({
      tenantId: claims.tenant_id,
      credentialId: claims.credential_id,
      eventType: auditEvent,
      idempotencyKey: randomUUID(),
      occurredAt: nowSeconds(),
    });
  }

  async function verifyPresentation({
    credential, tenantId, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
  }) {
    const claims = credentialClaims(credential, { tenantId });
    const auditReceipt = await proveHolder({
      claims, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
      allowedStatuses: ['active'],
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
    credential, tenantId, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
    reason, idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    const credentialId = claims.credential_id;
    if (!validIdempotencyKey(idempotencyKey) ||
        typeof reason !== 'string' || !/^[A-Za-z0-9._:-]{1,64}$/.test(reason)) {
      throw fail('Credential revocation request is invalid.', 'PORTABLE_REVOCATION_REQUEST_INVALID');
    }
    await proveHolder({
      claims, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
      allowedStatuses: ['active', 'suspended'],
      auditEvent: 'credential.revocation-authorized',
    });
    let result;
    try {
      result = await authority.revokeCredential({ tenantId, credentialId, reason, idempotencyKey });
      if (!result || result.status !== 'revoked' || !Number.isInteger(result.statusVersion)) {
        throw new Error('invalid revocation result');
      }
      const sessions = await authority.revokeAllSessions({
        tenantId, credentialId, idempotencyKey: idempotencyKey + ':sessions',
      });
      if (!sessions || sessions.revoked !== true) throw new Error('session revocation incomplete');
    } catch {
      throw fail('Credential revocation or session invalidation did not complete.',
        'PORTABLE_REVOCATION_FAILED');
    }
    const auditReceipt = await appendAudit({
      tenantId, credentialId, eventType: 'credential.revoked',
      idempotencyKey: idempotencyKey + ':audit', occurredAt: nowSeconds(),
    });
    return Object.freeze({ status: 'revoked', statusVersion: result.statusVersion, auditReceipt });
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
          !Number.isInteger(recovered.statusVersion) || recovered.statusVersion < 1) {
        throw new Error('invalid recovery result');
      }
      const sessions = await authority.revokeAllSessions({
        tenantId: previous.tenant_id,
        credentialId: previous.credential_id,
        idempotencyKey: idempotencyKey + ':old-sessions',
      });
      if (!sessions || sessions.revoked !== true) throw new Error('old sessions remain active');
    } catch {
      throw fail('Credential recovery did not atomically replace the previous holder binding.',
        'PORTABLE_RECOVERY_FAILED');
    }
    const credential = await signCredential({
      tenantId: previous.tenant_id,
      subject: previous.sub,
      credentialId: newCredentialId,
      holderJwk,
      proofingReference,
      assuranceLevel: proofing.assuranceLevel,
      verifiedAt: proofing.verifiedAt,
      statusVersion: recovered.statusVersion,
    });
    const auditReceipt = await appendAudit({
      tenantId: previous.tenant_id,
      credentialId: newCredentialId,
      eventType: 'credential.recovered',
      idempotencyKey: idempotencyKey + ':audit',
      occurredAt: nowSeconds(),
    });
    return Object.freeze({ credential, credentialId: newCredentialId, auditReceipt });
  }

  async function exportIdentity({
    credential, tenantId, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
    idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    await proveHolder({
      claims, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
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
        !Number.isFinite(exported.createdAt)) {
      throw fail('The external privacy-export authority returned an invalid package.', 'PORTABLE_EXPORT_INVALID');
    }
    const auditReceipt = await appendAudit({
      tenantId: claims.tenant_id,
      credentialId: claims.credential_id,
      eventType: 'identity.exported',
      idempotencyKey: idempotencyKey + ':audit',
      occurredAt: nowSeconds(),
    });
    return Object.freeze({ ...exported, auditReceipt });
  }

  async function deleteIdentity({
    credential, tenantId, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
    idempotencyKey,
  }) {
    const claims = credentialClaims(credential, { tenantId, allowExpired: true });
    if (!validIdempotencyKey(idempotencyKey)) {
      throw fail('A stable idempotency key is required.', 'PORTABLE_IDEMPOTENCY_KEY_INVALID');
    }
    await proveHolder({
      claims, challengeId, challenge, assertion, expectedOrigin, expectedRpId,
      allowedStatuses: ['active', 'suspended'],
      auditEvent: 'identity.delete-authorized',
    });
    let deletion;
    try {
      deletion = await authority.deleteIdentity({
        tenantId: claims.tenant_id,
        subject: claims.sub,
        credentialId: claims.credential_id,
        idempotencyKey,
      });
      if (!deletion || deletion.deleted !== true || !Number.isFinite(deletion.deletedAt)) {
        throw new Error('invalid deletion receipt');
      }
      const sessions = await authority.revokeAllSessions({
        tenantId: claims.tenant_id,
        credentialId: claims.credential_id,
        idempotencyKey: idempotencyKey + ':sessions',
      });
      if (!sessions || sessions.revoked !== true) throw new Error('session revocation incomplete');
    } catch {
      throw fail('Identity deletion and session revocation did not complete.',
        'PORTABLE_DELETION_FAILED');
    }
    const auditReceipt = await appendAudit({
      tenantId: claims.tenant_id,
      credentialId: claims.credential_id,
      eventType: 'identity.deleted',
      idempotencyKey: idempotencyKey + ':audit',
      occurredAt: nowSeconds(),
    });
    return Object.freeze({ ...deletion, auditReceipt });
  }

  return Object.freeze({
    issueCredential,
    createHolderChallenge,
    verifyPresentation,
    revokeCredential,
    recoverCredential,
    exportIdentity,
    deleteIdentity,
  });
}
