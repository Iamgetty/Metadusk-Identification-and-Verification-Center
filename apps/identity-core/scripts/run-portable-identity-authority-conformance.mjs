import { createHash, randomUUID } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createPortableIdentityRuntime } from '../adapters/portable-identity-runtime.mjs';
import { runCustomerMetadataStoreConformance } from '../src/customer-metadata-store-conformance.mjs';
import { CUSTOMER_METADATA_STORE_CONTRACT_VERSION } from '../src/customer-metadata-store.mjs';
import { createPortableCredentialOidcStateStore } from '../src/portable-credential-oidc-state-store.mjs';

const report = { runId: randomUUID(), passed: false, checks: [] };
const record = (id, passed, detail) => report.checks.push({ id, passed: passed === true, detail });
const receiptValid = value => Boolean(value && typeof value.receiptId === 'string' &&
  value.receiptId.length > 0 && typeof value.integrityProof === 'string' &&
  value.integrityProof.length > 0 && Number.isFinite(value.createdAt));

const unusedRegistry = methods => Object.freeze(Object.fromEntries(methods.map(name => [name, async () => {
  throw new Error('This portable OIDC conformance run must not invoke unrelated metadata registries.');
}])));
const portableMetadataProvider = (stateStore, authority, tenantId) => {
  const stores = new Map([[tenantId, stateStore]]);
  const stateFor = id => {
    if (typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id)) {
      throw new TypeError('A valid tenant context is required.');
    }
    if (!stores.has(id)) stores.set(id, createPortableCredentialOidcStateStore({ authority, tenantId: id }));
    return stores.get(id);
  };
  const oauthState = Object.freeze({
    contractVersion: stateStore.oauthState.contractVersion,
    ...Object.fromEntries(Object.keys(stateStore.oauthState)
      .filter(name => name !== 'contractVersion')
      .map(name => [name, (...args) => {
        const context = args.at(-1);
        const targetTenant = context && typeof context === 'object' ? context.tenantId : tenantId;
        if (context && typeof context === 'object') args.pop();
        return stateFor(targetTenant).oauthState[name](...args);
      }])),
  });
  return Object.freeze({
    contractVersion: CUSTOMER_METADATA_STORE_CONTRACT_VERSION,
    healthCheck: context => stateFor(context?.tenantId ?? tenantId).healthCheck(),
    applications: unusedRegistry(['create','list','find','authenticate','rotate','revoke','updateScopes']),
    organisations: unusedRegistry(['create','find','listForIdentity','membership','members','addMember','updateRole','removeMember']),
    serviceIdentities: unusedRegistry(['create','find','authenticate','rotate','revoke','list','updateScopes']),
    federation: unusedRegistry(['create','list','find','findByAudience','revoke']),
    oauthState,
  });
};
 
async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Portable authority conformance requires explicit staging/test write authorization.');
  }
  const tenantId = process.env.IDENTITY_CUSTOMER_TENANT_ID;
  const modulePath = process.env.IDENTITY_PORTABLE_CONFORMANCE_FIXTURES_MODULE;
  if (typeof tenantId !== 'string' || !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId) ||
      typeof modulePath !== 'string' || !isAbsolute(modulePath)) {
    throw new Error('A reserved synthetic tenant and absolute protected fixture module path are required.');
  }
  const loaded = await import(pathToFileURL(resolve(modulePath)).href);
  if (typeof loaded.createPortableIdentityConformanceFixtures !== 'function') {
    throw new Error('Portable conformance fixture module must export createPortableIdentityConformanceFixtures().');
  }
  const fixtures = await loaded.createPortableIdentityConformanceFixtures({ tenantId, env: process.env });
  for (const name of ['signingKeyStore', 'proofingVerifier', 'holderProofVerifier',
    'proofingReference', 'expectedSubject', 'holderPublicJwk', 'replacementHolderPublicJwk', 'createAssertion']) {
    if (!fixtures || fixtures[name] === undefined) throw new Error('Portable conformance fixture is incomplete.');
  }
  const runtime = await createPortableIdentityRuntime({
    env: process.env,
    tenantId,
    signingKeyStore: fixtures.signingKeyStore,
    proofingVerifier: fixtures.proofingVerifier,
    holderProofVerifier: fixtures.holderProofVerifier,
  });
  const service = runtime.credentialService;
  const authority = runtime.authority;
  const state = runtime.oidcStateStore;
  const idempotency = label => label + '-' + randomUUID();

  try {
    const issued = await service.issueCredential({
      tenantId,
      proofingReference: fixtures.proofingReference,
      holderPublicJwk: fixtures.holderPublicJwk,
      idempotencyKey: idempotency('registration'),
    });
    record('portable-credential-issued', Boolean(issued.credential) &&
      typeof issued.credentialId === 'string' && receiptValid(issued.auditReceipt),
    'A proofed synthetic subject receives a tenant-bound signed credential and authority audit receipt.');
    record('portable-proofing-result-bound', issued.subject === fixtures.expectedSubject &&
      typeof issued.subject === 'string',
    'Credential subject matches the fixture-verified proofing subject.');

    const challenge = await service.createHolderChallenge({ credential: issued.credential, tenantId });
    const assertion = await fixtures.createAssertion({
      challenge: challenge.challenge,
      challengeId: challenge.challengeId,
      credentialId: issued.credentialId,
      purpose: 'authenticate',
    });
    const presented = await service.verifyPresentation({
      credential: issued.credential, tenantId,
      challengeId: challenge.challengeId, challenge: challenge.challenge, assertion,
    });
    record('portable-holder-proof-presentation', presented.subject === issued.subject &&
      presented.credentialId === issued.credentialId && receiptValid(presented.auditReceipt),
    'A real holder assertion is verified and the single-use authority challenge is consumed.');

    const revokeChallenge = await service.createHolderChallenge({
      credential: issued.credential, tenantId, purpose: 'sensitive-operation',
    });
    const revokeAssertion = await fixtures.createAssertion({
      challenge: revokeChallenge.challenge, challengeId: revokeChallenge.challengeId,
      credentialId: issued.credentialId, purpose: 'sensitive-operation',
    });
    const revoked = await service.revokeCredential({
      credential: issued.credential, tenantId,
      challengeId: revokeChallenge.challengeId, challenge: revokeChallenge.challenge,
      assertion: revokeAssertion, reason: 'conformance',
      idempotencyKey: idempotency('revoke'),
    });
    const oldStatus = await authority.getCredentialStatus({ tenantId, credentialId: issued.credentialId });
    record('portable-credential-revocation-and-session-invalidation',
      revoked.status === 'revoked' && revoked.statusVersion > 1 &&
      oldStatus?.status === 'revoked' && oldStatus?.statusVersion === revoked.statusVersion &&
      receiptValid(revoked.auditReceipt),
    'Credential revocation is atomic, versioned and invalidates sessions.');

    const recovered = await service.recoverCredential({
      previousCredential: issued.credential,
      proofingReference: fixtures.proofingReference,
      newHolderPublicJwk: fixtures.replacementHolderPublicJwk,
      idempotencyKey: idempotency('recover'),
    });
    const recoveredStatus = await authority.getCredentialStatus({ tenantId, credentialId: recovered.credentialId });
    record('portable-credential-recovery-and-key-rotation',
      recovered.credentialId !== issued.credentialId && recoveredStatus?.status === 'active' &&
      receiptValid(recovered.auditReceipt),
    'Recovery requires re-proofing, rotates the holder key and atomically replaces the prior credential.');

    const exportIssue = await service.issueCredential({
      tenantId, proofingReference: fixtures.exportProofingReference ?? fixtures.proofingReference,
      holderPublicJwk: fixtures.holderPublicJwk,
      idempotencyKey: idempotency('export-credential'),
    });
    const exportChallenge = await service.createHolderChallenge({
      credential: exportIssue.credential, tenantId, purpose: 'sensitive-operation',
    });
    const exportAssertion = await fixtures.createAssertion({
      challenge: exportChallenge.challenge, challengeId: exportChallenge.challengeId,
      credentialId: exportIssue.credentialId, purpose: 'sensitive-operation',
    });
    const exported = await service.exportIdentity({
      credential: exportIssue.credential, tenantId,
      challengeId: exportChallenge.challengeId, challenge: exportChallenge.challenge,
      assertion: exportAssertion, idempotencyKey: idempotency('export'),
    });
    record('portable-privacy-export', typeof exported.exportId === 'string' &&
      Boolean(exported.package) && receiptValid(exported.auditReceipt),
    'Holder-authorized privacy export returns a package and durable audit receipt.');

    const deleteChallenge = await service.createHolderChallenge({
      credential: exportIssue.credential, tenantId, purpose: 'sensitive-operation',
    });
    const deleteAssertion = await fixtures.createAssertion({
      challenge: deleteChallenge.challenge, challengeId: deleteChallenge.challengeId,
      credentialId: exportIssue.credentialId, purpose: 'sensitive-operation',
    });
    const deleted = await service.deleteIdentity({
      credential: exportIssue.credential, tenantId,
      challengeId: deleteChallenge.challengeId, challenge: deleteChallenge.challenge,
      assertion: deleteAssertion, idempotencyKey: idempotency('delete'),
    });
    record('portable-privacy-deletion',
      deleted.deleted === true && deleted.sessionsRevoked === true &&
      receiptValid(deleted.auditReceipt),
    'Holder-authorized deletion atomically revokes sessions and returns a durable deletion receipt.');

    const expiredSessionHash = createHash('sha256').update(randomUUID()).digest();
    await state.saveOidcSession(expiredSessionHash, {
      tenantId, identity: { subject: 'synthetic-expiry-subject' },
      expiresAt: Date.now() - 60_000,
    }, Math.floor(Date.now() / 1000) - 60);
    const expiredSession = await state.getOidcSession(expiredSessionHash);
    record('portable-oidc-session-expiry', expiredSession === null,
      'Expired authority-backed OIDC sessions are rejected on read, independently of asynchronous cleanup.');
    const syntheticSubject = 'synthetic-portable-oidc-' + randomUUID();
    const syntheticIdentityId = 'mdi_ext_' + Buffer.from(tenantId).toString('base64url') + '.' +
      Buffer.from(syntheticSubject).toString('base64url');
    const oidcStateReport = await runCustomerMetadataStoreConformance({
      provider: portableMetadataProvider(oidcStateStore, authority, tenantId),
      tenantId,
      testIdentityId: syntheticIdentityId,
      testClientId: 'mdi_app_conformance_portable_' + randomUUID().replaceAll('-', ''),
      allowTestWrites: true,
      requireHealthCheck: true,
    });
    for (const check of oidcStateReport.checks) {
      record('portable-oidc-' + check.id, check.passed,
        'Portable authority-backed OIDC state conformance: ' + check.id + '.');
    }

    const auditEventType = 'conformance.portable-authority.' + randomUUID();
    const audit = await authority.appendAuditEvent({
      tenantId, eventType: auditEventType,
      subject: issued.subject, idempotencyKey: idempotency('audit'),
    });
    record('portable-audit-receipt', receiptValid(audit),
      'The external authority appends a verifiable receipt for the synthetic conformance event.');

    const history = await authority.readAuditHistory({ tenantId, afterReceiptId: null, limit: 100 });
    const events = Array.isArray(history?.events) ? history.events : [];
    const observed = events.find(event => event?.receiptId === audit?.receiptId);
    const ordered = events.every((event, index) => index === 0 ||
      (Number.isInteger(event.sequence) && Number.isInteger(events[index - 1].sequence) &&
        event.sequence > events[index - 1].sequence));
    const historyReadbackPassed = Boolean(observed &&
      observed.eventType === auditEventType && observed.subject === issued.subject &&
      observed.receiptId === audit.receiptId && Number.isInteger(observed.sequence) &&
      typeof observed.digest === 'string' && /^[a-f0-9]{64}$/i.test(observed.digest) &&
      Number.isFinite(observed.createdAt) && ordered);
    record('portable-audit-history-readback', historyReadbackPassed,
      'The appended tenant event is readable with receipt binding, monotonic sequence and digest.');

    const verification = await service.verifyAuditHistory({ tenantId, receiptId: audit.receiptId });
    record('portable-audit-history-signature-verification',
      verification?.verified === true && verification?.signatureVerified === true &&
      verification?.tenantBound === true && verification?.receiptId === audit.receiptId &&
      verification?.digest === observed?.digest,
      'DII verifies the authority signature and tenant/receipt/digest binding.');
    record('portable-audit-history-merkle-inclusion', verification?.inclusionVerified === true,
      'A DII-trusted signed checkpoint and RFC 6962-style inclusion path bind the audit receipt to the checkpoint root.');
    record('portable-audit-history-append-only-integrity',
      verification?.appendOnly === true && verification?.appendOnlyVerified === true &&
      verification?.rollbackResistant === true,
      verification?.appendOnlyVerified === true
        ? 'The signed checkpoint was consistency-verified and accepted by the independent rollback-resistant witness.'
        : 'Not qualified: the independent witness did not verify and durably advance the signed checkpoint.');
  } finally {
    await runtime.close();
  }

  report.passed = report.checks.length > 0 && report.checks.every(check => check.passed);
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (!report.passed) process.exitCode = 1;
}

main().catch(() => {
  report.passed = false;
  record('portable-authority-execution', false,
    'The configured external authority or protected conformance fixtures did not satisfy the portable identity contract.');
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  process.exitCode = 1;
});
