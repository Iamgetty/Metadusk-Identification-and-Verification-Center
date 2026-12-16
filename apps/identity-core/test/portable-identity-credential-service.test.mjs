import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID, generateKeyPairSync, sign } from 'node:crypto';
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
  const auditKeyPair = generateKeyPairSync('ed25519');
  const auditPublicJwk = auditKeyPair.publicKey.export({ format: 'jwk' });
  const makeAuditProof = ({ tenantId: proofTenantId, receiptId, digest, keyId = 'dii-audit-test-key', issuedAt = now / 1000 }) => {
    const payload = JSON.stringify([1, keyId, proofTenantId, receiptId, digest, issuedAt]);
    return { version: 1, keyId, tenantId: proofTenantId, receiptId, digest, issuedAt,
      signature: sign(null, Buffer.from(payload, 'utf8'), auditKeyPair.privateKey).toString('base64url') };
  };
  const makeAuditProofJws = ({ tenantId: proofTenantId, receiptId, digest, keyId = 'dii-audit-test-key', issuedAt = now / 1000 }) => {
    const proof = { version: 1, keyId, tenantId: proofTenantId, receiptId, digest, issuedAt };
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: keyId })).toString('base64url');
    const claims = Buffer.from(JSON.stringify(proof)).toString('base64url');
    return { ...proof, signature: sign(null, Buffer.from(header + '.' + claims, 'utf8'), auditKeyPair.privateKey).toString('base64url') };
  };
  const makeAuditInclusionProof = ({ tenantId: proofTenantId, receiptId, digest }) => {
    const leaf = {
      version: 1, tenantId: proofTenantId, receiptId, sequence: 1,
      digest, createdAt: now / 1000,
    };
    const canonicalLeaf = JSON.stringify([
      1, leaf.tenantId, leaf.receiptId, leaf.sequence, leaf.digest, leaf.createdAt,
    ]);
    const rootHash = createHash('sha256')
      .update(Buffer.from([0]))
      .update(Buffer.from(canonicalLeaf, 'utf8'))
      .digest('hex');
    const checkpoint = {
      version: 1, keyId: 'dii-audit-test-key', tenantId: proofTenantId,
      treeSize: 1, rootHash, issuedAt: now / 1000,
    };
    const checkpointPayload = JSON.stringify([
      checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
      checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
    ]);
    checkpoint.signature = sign(null, Buffer.from(checkpointPayload, 'utf8'),
      auditKeyPair.privateKey).toString('base64url');
    return { checkpoint, leaf, leafIndex: 0, inclusionPath: [] };
  };
  const signingKeyStore = overrides.signingKeyStore ?? new Ed25519SigningKeyStore();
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
    async verifyAuditHistory({ tenantId: requestedTenant, receiptId }) {
      const digest = 'a'.repeat(64);
      const inclusionProof = makeAuditInclusionProof({
        tenantId: requestedTenant, receiptId, digest,
      });
      return {
        proof: overrides.auditProofMode === 'jws'
          ? makeAuditProofJws({ tenantId: requestedTenant, receiptId, digest })
          : makeAuditProof({ tenantId: requestedTenant, receiptId, digest }),
        inclusionProof,
        checkpoint: inclusionProof.checkpoint,
        consistencyPath: [],
      };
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
      return { consumed: true, authenticatorCredentialBound: true,
        authenticatorCounterAccepted: true, authenticatorCounterMode: 'zero-counter',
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
      return { verified: true, signCount: 0, userPresent: true, userVerified: true, rpId: 'example.test' };
    },
  };
  const service = createPortableIdentityCredentialService({
    signingKeyStore,
    authority: { ...authority, ...overrides.authority },
    proofingVerifier: overrides.proofingVerifier ?? proofingVerifier,
    holderProofVerifier: overrides.holderProofVerifier ?? holderProofVerifier,
    auditVerificationKeys: overrides.auditVerificationKeys ?? [{ keyId: 'dii-audit-test-key', publicJwk: auditPublicJwk }],
    auditCheckpointWitness: overrides.auditCheckpointWitness,
    issuer,
    audience,
    expectedOrigins: ['https://client.example.test'],
    rpId: 'example.test',
    clock: () => now,
  });
  return { service, authority, state, holderPublicJwk, proofingVerifier, holderProofVerifier, makeAuditProof, makeAuditProofJws };
}

async function issued(fx) {
  return fx.service.issueCredential({
    tenantId,
    proofingReference,
    holderPublicJwk: fx.holderPublicJwk,
    idempotencyKey: 'case-0001',
  });
}

test('reads bounded tenant-scoped audit history and verifies append-only integrity', async () => {
  const digest = 'a'.repeat(64);
  const fx = fixture({
    authority: {
      async readAuditHistory(input) {
        assert.equal(input.tenantId, tenantId);
        assert.equal(input.limit, 10);
        return { events: [
          { receiptId: 'receipt-1', eventType: 'credential.issued', sequence: 1, digest, createdAt: now / 1000, tenantId },
          { receiptId: 'receipt-2', eventType: 'credential.presented', sequence: 2, digest, createdAt: now / 1000, tenantId },
        ], nextAfterReceiptId: 'receipt-2' };
      },
    },
  });
  const page = await fx.service.readAuditHistory({ tenantId, limit: 10 });
  assert.equal(page.events.length, 2);
  assert.equal(page.nextAfterReceiptId, 'receipt-2');
  assert.equal(Object.isFrozen(page.events), true);
  const verification = await fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-2' });
  assert.equal(verification.verified, true);
  assert.equal(verification.signatureVerified, true);
  assert.equal(verification.appendOnly, false);
  assert.equal(verification.appendOnlyVerified, false);
  assert.equal(verification.tenantBound, true);
});

test('reports append-only integrity only after signed checkpoint inclusion and independent witness advancement', async () => {
  const witnessed = [];
  const fx = fixture({
    auditCheckpointWitness: {
      async verifyAndAdvance(input) {
        witnessed.push(input);
        return {
          verified: true,
          appendOnlyVerified: true,
          rollbackResistant: true,
          tenantId: input.tenantId,
          treeSize: input.checkpoint.treeSize,
          rootHash: input.checkpoint.rootHash,
        };
      },
    },
  });
  const result = await fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-witnessed' });
  assert.equal(result.signatureVerified, true);
  assert.equal(result.inclusionVerified, true);
  assert.equal(result.appendOnly, true);
  assert.equal(result.appendOnlyVerified, true);
  assert.equal(result.rollbackResistant, true);
  assert.equal(result.witnessedCheckpoint.treeSize, 1);
  assert.equal(witnessed.length, 1);
  assert.equal(witnessed[0].tenantId, tenantId);
  assert.equal(witnessed[0].checkpoint.tenantId, tenantId);
});

test('keeps append-only integrity false when the independent witness rejects checkpoint advancement', async () => {
  const fx = fixture({
    auditCheckpointWitness: {
      async verifyAndAdvance() {
        throw Object.assign(new Error('private witness detail'), {
          code: 'PORTABLE_AUDIT_CONSISTENCY_FAILED',
        });
      },
    },
  });
  const result = await fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-unwitnessed' });
  assert.equal(result.signatureVerified, true);
  assert.equal(result.inclusionVerified, true);
  assert.equal(result.appendOnly, false);
  assert.equal(result.appendOnlyVerified, false);
  assert.equal(result.rollbackResistant, false);
  assert.equal(JSON.stringify(result).includes('private witness detail'), false);
});

test('rejects malformed, unordered and cross-tenant audit history', async () => {
  for (const events of [
    [{ receiptId: 'r1', eventType: 'credential.issued', sequence: 2, digest: 'a'.repeat(64), createdAt: now },
     { receiptId: 'r2', eventType: 'credential.issued', sequence: 1, digest: 'b'.repeat(64), createdAt: now }],
    [{ receiptId: 'r1', eventType: 'credential.issued', sequence: 1, digest: 'a'.repeat(64), createdAt: now, tenantId: 'other-tenant' }],
    [{ receiptId: 'r1', eventType: 'credential.issued', sequence: 1, digest: 'a'.repeat(64), createdAt: now }],
  ]) {
    const fx = fixture({ authority: { async readAuditHistory() { return { events }; } } });
    await assert.rejects(() => fx.service.readAuditHistory({ tenantId }), { code: 'PORTABLE_AUDIT_HISTORY_INVALID' });
  }
});

test('rejects unsigned audit claims, unknown keys, tampering, cross-tenant and future proofs', async () => {
  const digest = 'b'.repeat(64);
  const cases = [
    () => ({ verified: true, appendOnly: true, tenantBound: true, receiptId: 'receipt-1', digest }),
    makeProof => ({ proof: { ...makeProof({ tenantId, receiptId: 'receipt-1', digest }), keyId: 'unknown-key' } }),
    makeProof => {
      const proof = makeProof({ tenantId, receiptId: 'receipt-1', digest });
      return { proof: { ...proof, digest: 'c'.repeat(64) } };
    },
    makeProof => ({ proof: makeProof({ tenantId: 'another-tenant', receiptId: 'receipt-1', digest }) }),
    makeProof => ({ proof: makeProof({ tenantId, receiptId: 'receipt-1', digest, issuedAt: now / 1000 + 60 }) }),
  ];
  for (const makeResult of cases) {
    let makeProof;
    const fx = fixture({
      authority: {
        async verifyAuditHistory() { return makeResult(makeProof); },
      },
    });
    makeProof = fx.makeAuditProof;
    await assert.rejects(() => fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-1' }),
      { code: 'PORTABLE_AUDIT_VERIFICATION_FAILED' });
  }
});

test('audit history query and verification fail closed on invalid input or unverifiable results', async () => {
  const fx = fixture({ authority: {
    async readAuditHistory() { return { events: [] }; },
    async verifyAuditHistory() { return { verified: false, appendOnly: false, tenantBound: false }; },
  } });
  await assert.rejects(() => fx.service.readAuditHistory({ tenantId, limit: 101 }),
    { code: 'PORTABLE_AUDIT_HISTORY_QUERY_INVALID' });
  await assert.rejects(() => fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-1' }),
    { code: 'PORTABLE_AUDIT_VERIFICATION_FAILED' });
});


test('fails closed when authority does not attest atomic authenticator binding and counter enforcement', async () => {
  const fx = fixture({
    authority: {
      async consumeHolderChallenge() {
        return {
          consumed: true,
          auditReceipt: { receiptId: randomUUID(), integrityProof: 'signed-audit-receipt', createdAt: now / 1000 },
        };
      },
    },
  });
  const result = await issued(fx);
  const challenge = await fx.service.createHolderChallenge({ credential: result.credential, tenantId });
  await assert.rejects(() => fx.service.verifyPresentation({
    credential: result.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { fixture: true },
  }), { code: 'PORTABLE_AUTHENTICATOR_COUNTER_UNVERIFIED' });
  assert.equal(fx.state.consumed.has(challenge.challengeId), false);
});

test('rejects future-dated identity proofing results', async () => {
  const fx = fixture({
    proofingVerifier: {
      async verify({ tenantId: requestedTenant }) {
        return {
          verified: true,
          subject,
          assuranceLevel: 'IAL2',
          verifiedAt: now + 60_000,
          tenantId: requestedTenant,
        };
      },
    },
  });
  await assert.rejects(() => issued(fx), { code: 'PORTABLE_PROOFING_NOT_VERIFIED' });
  assert.equal(fx.state.registered.length, 0);
});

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

test('revokes a newly registered credential when DII signing fails', async () => {
  const fx = fixture({
    signingKeyStore: {
      async signClaims() { throw new Error('signer unavailable'); },
      verifyToken() { return null; },
    },
  });
  await assert.rejects(() => issued(fx), { code: 'PORTABLE_CREDENTIAL_ISSUANCE_FAILED' });
  assert.equal(fx.state.status, 'revoked');
  assert.equal(fx.state.statusVersion, 2);
  assert.ok(fx.state.audit.includes('credential.revoked'));
});

test('reports an orphaned registration if signing fails and compensation cannot revoke it', async () => {
  const fx = fixture({
    signingKeyStore: {
      async signClaims() { throw new Error('signer unavailable'); },
      verifyToken() { return null; },
    },
    authority: {
      async revokeCredential() { throw new Error('authority unavailable'); },
    },
  });
  await assert.rejects(() => issued(fx), { code: 'PORTABLE_CREDENTIAL_ISSUANCE_ORPHANED' });
  assert.equal(fx.state.status, 'active');
});

test('rejects malformed holder challenge identifiers from the authority', async () => {
  const fx = fixture({
    authority: {
      async createHolderChallenge() {
        return {
          challengeId: 'short',
          challenge: Buffer.from(randomUUID() + randomUUID()).toString('base64url'),
          expiresAt: now / 1000 + 60,
        };
      },
    },
  });
  const credential = await issued(fx);
  await assert.rejects(() => fx.service.createHolderChallenge({
    credential: credential.credential,
    tenantId,
  }), { code: 'PORTABLE_CHALLENGE_INVALID' });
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

test('rejects holder verifiers that return an unqualified boolean', async () => {
  const fx = fixture({ holderProofVerifier: { async verifyAssertion() { return true; } } });
  const issuedCredential = await issued(fx);
  const challenge = await fx.service.createHolderChallenge({
    credential: issuedCredential.credential,
    tenantId,
  });
  await assert.rejects(() => fx.service.verifyPresentation({
    credential: issuedCredential.credential,
    tenantId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    assertion: { type: 'synthetic-webauthn-assertion' },
  }), { code: 'PORTABLE_HOLDER_PROOF_INVALID' });
  assert.equal(fx.state.consumed.has(challenge.challengeId), false);
});

test('rejects verified assertions without explicit user verification and RP binding', async () => {
  for (const result of [
    { verified: true, signCount: 1, userPresent: true, userVerified: false, rpId: 'example.test' },
    { verified: true, signCount: 1, userPresent: true, userVerified: true, rpId: 'attacker.example' },
  ]) {
    const fx = fixture({ holderProofVerifier: { async verifyAssertion() { return result; } } });
    const issuedCredential = await issued(fx);
    const challenge = await fx.service.createHolderChallenge({
      credential: issuedCredential.credential,
      tenantId,
    });
    await assert.rejects(() => fx.service.verifyPresentation({
      credential: issuedCredential.credential,
      tenantId,
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      assertion: { type: 'synthetic-webauthn-assertion' },
    }), { code: 'PORTABLE_HOLDER_PROOF_INVALID' });
    assert.equal(fx.state.consumed.has(challenge.challengeId), false);
  }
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

test('allows recovery signing to be retried with the same idempotency key', async () => {
  const managedKeys = new Ed25519SigningKeyStore();
  let failNextSignature = false;
  const fx = fixture({
    signingKeyStore: {
      async signClaims(claims) {
        if (failNextSignature) {
          failNextSignature = false;
          throw new Error('temporary signer outage');
        }
        return managedKeys.signClaims(claims);
      },
      verifyToken(token) { return managedKeys.verifyToken(token); },
    },
  });
  const previous = await issued(fx);
  const recoveryPair = generateKeyPairSync('ed25519');
  const args = {
    previousCredential: previous.credential,
    proofingReference,
    newHolderPublicJwk: recoveryPair.publicKey.export({ format: 'jwk' }),
    idempotencyKey: 'case-recovery-retry',
  };
  failNextSignature = true;
  await assert.rejects(() => fx.service.recoverCredential(args),
    { code: 'PORTABLE_RECOVERY_SIGNING_FAILED_RETRYABLE' });
  const recovered = await fx.service.recoverCredential(args);
  assert.equal(typeof recovered.credential, 'string');
  assert.ok(recovered.credentialId);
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


test('audit checkpoint witnessing fails closed when no independent witness is configured', async () => {
  const fx = fixture();
  await assert.rejects(
    fx.service.verifyAndWitnessAuditCheckpoint({
      tenantId, checkpoint: {}, consistencyPath: [],
    }),
    { code: 'PORTABLE_AUDIT_WITNESS_UNAVAILABLE' },
  );
});

test('portable credential service delegates checkpoint advancement to the independent witness', async () => {
  const observed = [];
  const fx = fixture({
    auditCheckpointWitness: {
      async verifyAndAdvance(input) {
        observed.push(input);
        return { verified: true, appendOnlyVerified: true, rollbackResistant: true,
          tenantId: input.tenantId, treeSize: input.checkpoint.treeSize, rootHash: input.checkpoint.rootHash };
      },
    },
  });
  const checkpoint = { version: 1, keyId: 'dii-audit-test-key', tenantId, treeSize: 1,
    rootHash: 'a'.repeat(64), issuedAt: now / 1000, signature: 'A'.repeat(86) };
  const result = await fx.service.verifyAndWitnessAuditCheckpoint({
    tenantId, checkpoint, consistencyPath: [],
  });
  assert.equal(result.appendOnlyVerified, true);
  assert.equal(observed.length, 1);
  assert.equal(observed[0].checkpoint, checkpoint);
});

test('verifies audit receipt signatures issued through the dedicated DII signer JWS endpoint', async () => {
  const fx = fixture({ auditProofMode: 'jws' });
  const result = await fx.service.verifyAuditHistory({ tenantId, receiptId: 'receipt-jws-signed' });
  assert.equal(result.verified, true);
  assert.equal(result.signatureVerified, true);
  assert.equal(result.inclusionVerified, true);
  assert.equal(result.tenantBound, true);
});
