import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync } from 'node:crypto';
import { Ed25519SigningKeyStore } from '../src/oauth-signing-keys.mjs';
import {
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS,
  PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES,
} from '../src/portable-identity-credential-authority-contract.mjs';
import { createPortableIdentityCredentialService } from '../src/portable-identity-credential-service.mjs';

const issuer = 'https://identity.example.test';
const audience = 'https://client.example.test';
const tenantId = 'tenant-portable-test';
const subject = 'subject-portable-test';
const proofingReference = 'proofing-ref-12345678';
const now = 1_800_000_000_000;

function fixture(overrides = {}) {
  const keyPair = generateKeyPairSync('ed25519');
  const holderPublicJwk = keyPair.publicKey.export({ format: 'jwk' });
  const signingKeyStore = new Ed25519SigningKeyStore();
  const state = {
    status: 'active',
    statusVersion: 1,
    registered: [],
    revoked: [],
    audit: [],
    challenges: new Map(),
    consumed: new Set(),
    deleted: false,
    lastExpectedOrigin: null,
    lastExpectedRpId: null,
  };
  const authority = {
    contractVersion: PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION,
    guarantees: Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_GUARANTEES.map(name => [name, true])),
    ...Object.fromEntries(PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_OPERATIONS.map(name => [name, async () => ({ accepted: true })])),
    async registerCredential(input) {
      state.registered.push(input);
      state.status = 'active';
      state.statusVersion = 1;
      state.audit.push('credential.issued');
      return { credentialId: input.credentialId, subject: input.subject, status: 'active', statusVersion: 1,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 } };
    },
    async getCredentialStatus() {
      return { status: state.status, statusVersion: state.statusVersion };
    },
    async createHolderChallenge(input) {
      const challenge = Buffer.from(randomUUID() + randomUUID()).toString('base64url');
      const challengeId = randomUUID();
      if (!input.allowedStatuses.includes(state.status) || input.expectedStatusVersion !== state.statusVersion) {
        throw new Error('credential status changed');
      }
      state.challenges.set(challengeId, { challenge, credentialId: input.credentialId,
        expectedStatusVersion: input.expectedStatusVersion, allowedStatuses: input.allowedStatuses });
      return { challengeId, challenge, expiresAt: Math.floor(now / 1000) + 120 };
    },
    async consumeHolderChallenge(input) {
      const stored = state.challenges.get(input.challengeId);
      if (!stored || stored.challenge !== input.challenge || stored.credentialId !== input.credentialId ||
          stored.expectedStatusVersion !== input.expectedStatusVersion ||
          !stored.allowedStatuses.includes(state.status) || state.statusVersion !== input.expectedStatusVersion ||
          state.consumed.has(input.challengeId)) return { consumed: false };
      state.consumed.add(input.challengeId);
      state.audit.push(input.auditEvent);
      return { consumed: true,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 } };
    },
    async revokeCredential(input) {
      state.status = 'revoked';
      state.statusVersion += 1;
      state.revoked.push('credential');
      state.audit.push('credential.revoked');
      return { status: 'revoked', previousStatusVersion: input.expectedStatusVersion,
        sessionsRevoked: true, statusVersion: state.statusVersion,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 } };
    },
    async recoverCredential(input) {
      state.status = 'active';
      state.statusVersion = 1;
      state.audit.push('credential.recovered');
      return {
        credentialId: input.newCredentialId,
        subject: input.subject,
        status: 'active',
        statusVersion: 1,
        previousCredentialStatus: 'revoked',
        previousStatusVersion: input.expectedPreviousStatusVersion,
        previousSessionsRevoked: true,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 },
      };
    },
    async revokeAllSessions() { return { revoked: true }; },
    async appendAuditEvent(input) {
      state.audit.push(input.eventType);
      return { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 };
    },
    async exportIdentity() {
      state.audit.push('identity.exported');
      return { exportId: randomUUID(), package: { format: 'portable-identity-export', data: {} }, createdAt: now / 1000,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 } };
    },
    async deleteIdentity(input) {
      const previousStatusVersion = input.expectedStatusVersion;
      state.status = 'deleted';
      state.statusVersion += 1;
      state.deleted = true;
      state.audit.push('identity.deleted');
      return { deleted: true, deletedAt: now / 1000, retentionExceptions: [],
        previousStatusVersion, sessionsRevoked: true,
        auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 } };
    },
  };
  const proofingVerifier = {
    async verify({ tenantId: requestedTenant, proofingReference: requestedReference }) {
      return {
        verified: true,
        subject,
        assuranceLevel: 'IAL2',
        verifiedAt: now,
        tenantId: requestedTenant,
        proofingReference: requestedReference,
      };
    },
  };
  const holderProofVerifier = {
    async verifyAssertion(input) {
      state.lastExpectedOrigin = input.expectedOrigin;
      state.lastExpectedRpId = input.expectedRpId;
      assert.equal(input.requireUserVerification, true);
      assert.deepEqual(input.credentialPublicJwk, holderPublicJwk);
      return true;
    },
  };
  const service = createPortableIdentityCredentialService({
    signingKeyStore,
    authority: { ...authority, ...overrides.authority },
    proofingVerifier: overrides.proofingVerifier ?? proofingVerifier,
    holderProofVerifier: overrides.holderProofVerifier ?? holderProofVerifier,
    issuer,
    audience,
    expectedOrigins: ['https://client.example.test'],
    rpId: 'example.test',
    clock: () => now,
  });
  return { service, authority, state, holderPublicJwk, proofingVerifier, holderProofVerifier };
}

async function issued(fx) {
  return fx.service.issueCredential({
    tenantId,
    proofingReference,
    holderPublicJwk: fx.holderPublicJwk,
    idempotencyKey: 'case-0001',
  });
}

test('issues a signed portable holder-bound credential without storing private key material', async () => {
  const fx = fixture();
  const result = await issued(fx);
  assert.equal(typeof result.credential, 'string');
  assert.equal(result.subject, subject);
  assert.equal(fx.state.registered.length, 1);
  assert.deepEqual(fx.state.registered[0].holderPublicJwk, fx.holderPublicJwk);
  assert.equal(Object.hasOwn(fx.state.registered[0].holderPublicJwk, 'd'), false);
  assert.equal(result.auditReceipt.integrityProof, 'signed-audit-receipt');
  assert.ok(fx.state.audit.includes('credential.issued'));
});

test('creates a one-time holder challenge and verifies proof of possession against current status', async () => {
  const fx = fixture();
  const issuedCredential = await issued(fx);
  const challenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
  });
  const verified = await fx.service.verifyPresentation({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
  });
  assert.equal(verified.subject, subject);
  assert.equal(verified.credentialId, issuedCredential.credentialId);
  assert.ok(fx.state.audit.includes('credential.presented'));
  await assert.rejects(() => fx.service.verifyPresentation({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
    expectedOrigin: 'https://client.example.test',
    expectedRpId: 'example.test',
  }), { code: 'PORTABLE_CHALLENGE_REPLAY' });
});

test('uses only the operator-configured WebAuthn origin and RP ID', async () => {
  const fx = fixture();
  const issuedCredential = await issued(fx);
  const challenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
  });
  await fx.service.verifyPresentation({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
    expectedOrigin: 'https://attacker.example',
    expectedRpId: 'attacker.example',
  });
  assert.equal(fx.state.lastExpectedOrigin, 'https://client.example.test');
  assert.equal(fx.state.lastExpectedRpId, 'example.test');
});

test('rejects revoked credentials before accepting holder proof', async () => {
  const fx = fixture();
  const issuedCredential = await issued(fx);
  fx.state.status = 'revoked';
  fx.state.statusVersion = 2;
  await assert.rejects(() => fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
  }), { code: 'PORTABLE_CREDENTIAL_NOT_ACTIVE' });
});

test('revocation invalidates credentials and all sessions and emits an audit receipt', async () => {
  const fx = fixture();
  const issuedCredential = await issued(fx);
  await assert.rejects(() => fx.service.revokeCredential({
    credential: issuedCredential.credential,
    tenantId,
    reason: 'user-request',
    idempotencyKey: 'case-0002',
  }), { code: 'PORTABLE_CHALLENGE_INVALID' });
  const challenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
    purpose: 'sensitive-operation',
  });
  const result = await fx.service.revokeCredential({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
    expectedOrigin: 'https://client.example.test',
    expectedRpId: 'example.test',
    reason: 'user-request',
    idempotencyKey: 'case-0002',
  });
  assert.equal(result.status, 'revoked');
  assert.equal(fx.state.status, 'revoked');
  assert.ok(fx.state.audit.includes('credential.revoked'));
});

test('recovery requires fresh proofing and atomically replaces the previous holder key', async () => {
  const fx = fixture();
  const oldCredential = await issued(fx);
  const recoveryPair = generateKeyPairSync('ed25519');
  const recoveryJwk = recoveryPair.publicKey.export({ format: 'jwk' });
  const recovered = await fx.service.recoverCredential({
    previousCredential: oldCredential.credential,
    proofingReference,
    newHolderPublicJwk: recoveryJwk,
    idempotencyKey: 'case-0003',
  });
  assert.notEqual(recovered.credentialId, oldCredential.credentialId);
  assert.equal(fx.state.audit.includes('credential.recovered'), true);
  assert.equal(fx.state.status, 'active');
});

test('privacy export and deletion are delegated and produce audit receipts', async () => {
  const fx = fixture();
  const issuedCredential = await issued(fx);
  await assert.rejects(() => fx.service.exportIdentity({
    credential: issuedCredential.credential,
    tenantId,
    idempotencyKey: 'case-0004',
  }), { code: 'PORTABLE_CHALLENGE_INVALID' });
  const exportChallenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
    purpose: 'sensitive-operation',
  });
  const exported = await fx.service.exportIdentity({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: exportChallenge.challengeId,
    challenge: exportChallenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
    expectedOrigin: 'https://client.example.test',
    expectedRpId: 'example.test',
    idempotencyKey: 'case-0004',
  });
  assert.equal(exported.package.format, 'portable-identity-export');
  const deleteChallenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
    purpose: 'sensitive-operation',
  });
  const deleted = await fx.service.deleteIdentity({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: deleteChallenge.challengeId,
    challenge: deleteChallenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
    expectedOrigin: 'https://client.example.test',
    expectedRpId: 'example.test',
    idempotencyKey: 'case-0005',
  });
  assert.equal(deleted.deleted, true);
  assert.equal(fx.state.deleted, true);
  assert.ok(fx.state.audit.includes('identity.exported'));
  assert.ok(fx.state.audit.includes('identity.deleted'));
});

test('external status and proofing outages fail closed', async () => {
  const fx = fixture({
    authority: {
      async getCredentialStatus() { throw new Error('secret provider response'); },
    },
  });
  const issuedCredential = await issued(fx);
  await assert.rejects(() => fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
  }), { code: 'PORTABLE_CREDENTIAL_STATUS_UNAVAILABLE' });
  const noProof = fixture({
    proofingVerifier: { async verify() { throw new Error('private provider details'); } },
  });
  await assert.rejects(() => issued(noProof), { code: 'PORTABLE_PROOFING_UNAVAILABLE' });
});

test('rejects private JWK material and malformed idempotency keys', async () => {
  const fx = fixture();
  await assert.rejects(() => fx.service.issueCredential({
    tenantId, proofingReference, holderPublicJwk: { ...fx.holderPublicJwk, d: 'private' },
    idempotencyKey: 'case-0001',
  }), { code: 'PORTABLE_HOLDER_KEY_INVALID' });
  await assert.rejects(() => fx.service.issueCredential({
    tenantId, proofingReference, holderPublicJwk: fx.holderPublicJwk, idempotencyKey: 'x',
  }), { code: 'PORTABLE_IDEMPOTENCY_KEY_INVALID' });
});
