import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const worker = await readFile(resolve(root, 'cloudflare/dii-state-authority-worker.mjs'), 'utf8');
const config = await readFile(resolve(root, 'wrangler.dii-state-authority.toml'), 'utf8');
const qualification = await readFile(resolve(root, 'cloudflare/dii-signer-qualification.mjs'), 'utf8');

test('DII state authority uses a SQLite-backed tenant-partitioned Durable Object', () => {
  assert.match(worker, /import \{ DurableObject \} from 'cloudflare:workers'/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS tenant_metadata/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS state_records/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS audit_events/);
  assert.match(worker, /TENANT_STATE\.idFromName\(tenantId\)/);
  assert.match(worker, /TENANT_ISOLATION_VIOLATION/);
  assert.match(config, /new_sqlite_classes = \["DiiTenantState"\]/);
  assert.match(config, /name = "metadusk-dii-state-authority"/);
  assert.match(config, /binding = "DII_SIGNER"/);
  assert.match(config, /workers_dev = false/);
});

test('state authority endpoint requires bearer authentication and bounded JSON input', () => {
  assert.match(worker, /DII_STATE_AUTHORITY_TOKEN/);
  assert.match(worker, /constantTimeEqual/);
  assert.match(worker, /524288/);
  assert.match(worker, /'cache-control': 'no-store'/);
});

test('bounded State Authority request parsing clears both source chunks and the assembled byte buffer', () => {
  assert.match(worker, /bytes\.fill\(0\)/);
  assert.match(worker, /for \(const chunk of chunks\) chunk\.fill\(0\)/);
  assert.match(worker, /new TextDecoder\('utf-8', \{ fatal: true \}\)\.decode\(bytes\)/);
});

test('production readiness probes live signer and independent witness before reporting runtime guarantees', () => {
  assert.match(worker, /signer\.fetch\(new Request\([\s\S]*?\/internal\/signing\/v1\/health/);
  assert.match(worker, /_callWitness\('health', \{ tenantId: input\.tenantId \}\)/);
  assert.match(worker, /signer-and-witness-runtime-not-configured-or-qualified/);
  assert.match(worker, /witnessHealth\.archiveConsistent === true/);
  assert.match(worker, /signerRuntime: signerReady/);
  assert.match(worker, /backup-and-restore-not-qualified/);
  assert.match(worker, /DII_SIGNER_SHARED_SECRET/);
  assert.match(worker, /DII_AUDIT_WITNESS_URL/);
  assert.match(worker, /DII_AUDIT_WITNESS_TOKEN/);
  assert.match(worker, /proof_signature TEXT NOT NULL/);
  assert.match(worker, /subjectHash: typeof subject === 'string' \? await digest\(subject\) : null/);
  assert.match(worker, /prepared\.subjectHash/);
  assert.match(worker, /createPortableAuditMerkleIndex/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS audit_merkle_nodes/);
  assert.match(worker, /CREATE TABLE IF NOT EXISTS audit_merkle_state/);
  assert.match(worker, /async _syncAuditMerkle/);
  assert.match(worker, /index\.consistencyPath/);
  assert.match(worker, /index\.inclusionPath/);
  assert.match(worker, /async _verifyAuditHistory/);
  assert.match(worker, /const AUDITED_OPERATIONS = new Set/);
  assert.match(worker, /for \(const receiptId of receiptIds\)/);
  assert.match(worker, /await this\._verifyAuditHistory\(\{ tenantId: input\.tenantId, receiptId \}\)/);
  assert.match(worker, /await this\._callWitness\('advance'/);
  assert.match(worker, /typeof input\.tenantId !== 'string' \|\| !TENANT\.test\(input\.tenantId\)/);
  assert.match(config, /workers_dev = false/);
  assert.match(config, /\[observability\.logs\][\s\S]*enabled = true/);
  assert.match(worker, /dii_state_authority_failure/);
  assert.doesNotMatch(worker, /state\.verifyAuditReceipt\(tenantId, receiptId\)/);
  assert.match(worker, /status: blockers\.length === 0 \? 'ready' : 'degraded'/);
  assert.doesNotMatch(worker, /AUDIT_TREE_CAPACITY_EXCEEDED/);
});

test('credential challenge and lifecycle paths use durable SQLite state', () => {
  for (const operation of [
    'registerCredential', 'getCredentialStatus', 'createHolderChallenge',
    'consumeHolderChallenge', 'revokeCredential', 'recoverCredential',
    'rotateHolderKey', 'revokeAllSessions', 'createOAuthState',
    'consumeOAuthState', 'createAuthorizationCode', 'redeemAuthorizationCode',
    'recordIssuedToken', 'isTokenRevoked', 'revokeToken', 'createOidcSession',
    'getOidcSession', 'deleteOidcSession',
  ]) assert.ok(worker.includes(`case '${operation}'`), operation);
  assert.match(worker, /transactionSync/);
});

test('MAS registration and replay protection reuse the existing tenant Durable Object state', () => {
  assert.match(worker, /'registerMasIdentity','resolveMasIdentity','consumeMasServiceNonce'/);
  assert.match(worker, /case 'resolveMasIdentity'/);
  assert.match(worker, /'mas-identity-principal'/);
  assert.match(worker, /case 'registerMasIdentity'/);
  assert.match(worker, /case 'consumeMasServiceNonce'/);
  assert.match(worker, /'dii\.mas\.registration', 'dii\.mas\.subject-resolution'/);
  assert.match(worker, /transactionSync\(\(\) => \{/);
  assert.match(worker, /'mas-identity'/);
  assert.match(worker, /'mas-service-nonce'/);
  assert.match(worker, /MAS_SERVICE_NONCE_INVALID/);
  assert.match(worker, /MAS_IDENTITY_REGISTRATION_INVALID/);
  assert.match(worker, /identityDigest/);
  assert.match(worker, /_commitAudit\(preparedAudit\)/);
  assert.doesNotMatch(worker, /passwordHash|passwordVerifier|passkeyPrivateKey|mfaSecret/);
});


test('MAS identity email validator accepts ordinary addresses and rejects whitespace or malformed domains', () => {
  const identityEmailGuard = worker.indexOf('identity.email.length > 254');
  const validatorStart = worker.indexOf('!/^', identityEmailGuard);
  const validatorEnd = worker.indexOf('/.test(identity.email)', validatorStart);
  assert.ok(identityEmailGuard >= 0 && validatorStart > identityEmailGuard && validatorEnd > validatorStart,
    'MAS identity email validator must exist after the email length checks');
  const emailPattern = new RegExp(worker.slice(validatorStart + 2, validatorEnd));
  assert.match('person@example.com', emailPattern);
  assert.doesNotMatch('person name@example.com', emailPattern);
  assert.doesNotMatch('person@example', emailPattern);
});


test('first-party DII identity-state operations are isolated from portable credentials and MAS-owned authentication state', () => {
  for (const operation of [
    'healthCheckDiiIdentityState', 'createOrRecoverDiiIdentity', 'getDiiIdentity', 'updateDiiIdentityProfile',
    'bindDiiProofingDecision', 'transitionDiiIdentityStatus',
    'claimDiiLifecycleOutbox', 'completeDiiLifecycleOutbox',
    'appendDiiAuditReceipt', 'readDiiAuditHistory', 'verifyDiiAuditHistory',
    'exportDiiIdentity', 'deleteDiiIdentity',
  ]) {
    assert.ok(worker.includes(`case '${operation}'`) || operation === 'healthCheckDiiIdentityState',
      operation + ' must be implemented or dispatched');
  }
  assert.match(worker, /const DII_IDENTITY_STATE_OPERATIONS = new Set\([\s\S]*?'updateDiiIdentityProfile'/,
    'profile updates must be registered in the authenticated identity-state operation set');
  assert.match(worker, /const allowed = identityStateRoute\s*\?\s*DII_IDENTITY_STATE_OPERATIONS/,
    'identity-state routes must dispatch through the dedicated operation allowlist');
  assert.match(worker, /profileVersion: 1, auditReceipt: receipt/, 'identity creation must return the initial profile version');
  assert.match(worker, /profileVersion: existing\.profileVersion \?\? 1/);
  assert.match(worker, /profileVersion: latest\.profileVersion \?\? 1/);
  assert.match(worker, /\/v1\/dii\/identity-state\//);
  assert.match(worker, /assertNoMasAuthenticationMaterial\(input\)/);
  assert.match(worker, /'dii-identity'/);
  assert.match(worker, /'dii-proofing'/);
  assert.match(worker, /'dii-lifecycle-outbox'/);
  assert.match(worker, /DII_IDENTITY_VERSION_CONFLICT/);
  assert.match(worker, /DII_LIFECYCLE_CLAIM_INVALID/);
  assert.match(worker, /leaseToken/);
  assert.match(worker, /dii\.identity\.status-changed/);
  assert.match(worker, /dii\.identity\.privacy-deleted/);
  assert.match(worker, /_verifyAuditHistory\(\{ tenantId: input\.tenantId, receiptId \}\)/);
  assert.doesNotMatch(worker, /case 'createAuthenticationSession'/);
  assert.doesNotMatch(worker, /case 'issueAccessToken'/);
  assert.doesNotMatch(worker, /case 'storeMasCredential'/);
});

test('DII organisation and membership operations are tenant-scoped, durable and audited', () => {
  for (const operation of [
    'createDiiOrganisation','getDiiOrganisation','listDiiOrganisationsForIdentity',
    'getDiiOrganisationMembers','addDiiOrganisationMember',
    'updateDiiOrganisationMemberRole','removeDiiOrganisationMember',
  ]) {
    assert.ok(worker.includes(`case '${operation}'`), operation + ' must be implemented');
    assert.ok(worker.includes(`'${operation}'`), operation + ' must be registered');
  }
  assert.match(worker, /'dii-organisation'/);
  assert.match(worker, /DII_ORGANISATION_VERSION_CONFLICT/);
  assert.match(worker, /DII_ORGANISATION_OWNER_PROTECTED/);
  assert.match(worker, /dii\.organisation\.created/);
  assert.match(worker, /dii\.organisation\.member-added/);
  assert.match(worker, /dii\.organisation\.member-role-updated/);
  assert.match(worker, /dii\.organisation\.member-removed/);
  assert.match(worker, /const identityStateRoute = url\.pathname\.startsWith\(identityStatePrefix\)/);
});

test('read-only signer qualification bypasses Durable Object state and requires service-token authentication', () => {
  assert.match(worker, /import \{ qualifyDiiSigner \} from '\.\/dii-signer-qualification\.mjs'/);
  assert.match(worker, /url\.pathname === '\/internal\/qualification\/signer'/);
  assert.match(worker, /request\.method !== 'GET'/);
  assert.ok(worker.includes("constantTimeEqual(request.headers.get('authorization') ?? '', 'Bearer ' + serviceToken)"));
  assert.match(worker, /const result = await qualifyDiiSigner\(env\)/);
  assert.match(qualification, /historicalKmsKeyContinuity: 'not_checked'/);
  for (const diagnostic of ['signer_transport_error', 'signer_response_invalid', 'signer_response_oversized',
    'signer_response_read_error', 'signer_upstream_unclassified', 'signer_key_discovery_invalid',
    'signer_signature_invalid', 'signer_qualification_internal_error']) {
    assert.ok(worker.includes(diagnostic), `qualification route must allow safe diagnostic ${diagnostic}`);
  }
  const routeStart = worker.indexOf("url.pathname === '/internal/qualification/signer'");
  const portableRoute = worker.indexOf("const identityStatePrefix = '/v1/dii/identity-state/'");
  assert.ok(routeStart >= 0 && portableRoute > routeStart);
  assert.doesNotMatch(worker.slice(routeStart, portableRoute), /TENANT_STATE|idFromName|state\.execute/);
});


test('State Authority failure telemetry is restricted to a fixed privacy-minimised allowlist', () => {
  const expected = "console.error(JSON.stringify({ event: 'dii_state_authority_failure', operation, code }))";
  assert.ok(worker.includes(expected), 'failure telemetry must emit only the fixed event, operation and symbolic code');
  const logIndex = worker.indexOf(expected);
  const logLine = worker.slice(logIndex, worker.indexOf(');', logIndex) + 2);
  assert.equal(logLine, expected + ';', 'failure log must not include exception text, stack, tenant, identity or request data');
  assert.match(worker, /safeStateAuthorityErrorCode\(error\)/);
  assert.match(worker, /dii-state-authority-error-code\.mjs/);
  assert.doesNotMatch(worker, /const code = typeof error\?\.message === 'string' && \/\^\[A-Z0-9_\]\{1,64\}\$\//);
  assert.doesNotMatch(worker, /console\.(?:log|info|warn)\([^\n]*(?:error|input|request|tenantId)/i);
});


test('DII application metadata is durable, non-secret, tenant-scoped and versioned', () => {
  for (const operation of [
    'createDiiApplicationMetadata','getDiiApplicationMetadata',
    'listDiiApplicationMetadataForOrganisation','updateDiiApplicationMetadata',
    'revokeDiiApplicationMetadata',
  ]) {
    assert.ok(worker.includes(`case '${operation}'`), operation + ' must be implemented');
    assert.ok(worker.includes(`'${operation}'`), operation + ' must be registered');
  }
  assert.match(worker, /'dii-application'/);
  assert.match(worker, /DII_APPLICATION_OWNER_NOT_AUTHORIZED/);
  assert.match(worker, /DII_APPLICATION_VERSION_CONFLICT/);
  assert.match(worker, /dii\.application\.created/);
  assert.match(worker, /dii\.application\.updated/);
  assert.match(worker, /dii\.application\.revoked/);
  assert.match(worker, /latest\.tokenVersion \+= 1/);
  assert.ok(worker.includes("from '../src/permissions.mjs'"));
  assert.doesNotMatch(worker.slice(worker.indexOf("case 'createDiiApplicationMetadata'"),
    worker.indexOf("case 'createDiiOrganisation'")), /clientSecret|secretHash|passwordVerifier|credentialSecret/);
});


test('DII State Authority operations cannot be reached through the portable identity route', () => {
  assert.match(worker, /const DII_IDENTITY_STATE_OPERATIONS = new Set/);
  assert.match(worker, /identityStateRoute\s*\?\s*DII_IDENTITY_STATE_OPERATIONS/);
  assert.match(worker, /filter\(operation => !DII_IDENTITY_STATE_OPERATIONS\.has\(operation\)\)/);
  for (const operation of [
    'createDiiApplicationMetadata','getDiiApplicationMetadata',
    'listDiiApplicationMetadataForOrganisation','updateDiiApplicationMetadata',
    'revokeDiiApplicationMetadata',
  ]) assert.match(worker, new RegExp(operation));
});


test('DII service identity metadata is non-secret, tenant-scoped, audited and versioned', () => {
  for (const operation of [
    'createDiiServiceIdentityMetadata','getDiiServiceIdentityMetadata',
    'listDiiServiceIdentityMetadataForOrganisation','updateDiiServiceIdentityMetadata',
    'revokeDiiServiceIdentityMetadata',
  ]) {
    assert.ok(worker.includes(`case '${operation}'`), operation + ' must be implemented');
    assert.ok(worker.includes(`'${operation}'`), operation + ' must be registered');
  }
  assert.match(worker, /'dii-service-identity'/);
  assert.match(worker, /DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED/);
  assert.match(worker, /DII_SERVICE_IDENTITY_VERSION_CONFLICT/);
  assert.ok(worker.includes('dii.service-identity.created'));
  assert.ok(worker.includes('dii.service-identity.updated'));
  assert.ok(worker.includes('dii.service-identity.revoked'));
  const start = worker.indexOf("case 'createDiiServiceIdentityMetadata'");
  const end = worker.indexOf("case 'getDiiServiceIdentityMetadata'", start);
  assert.ok(start >= 0 && end > start);
  assert.doesNotMatch(worker.slice(start, end), /clientSecret|secretHash|passwordVerifier|credentialSecret|accessToken/i);
});

test('DII authorization policy is versioned, organisation-scoped, permission-catalogue constrained and audited', () => {
  assert.match(worker, /case 'getDiiAuthorizationPolicy'/);
  assert.match(worker, /case 'updateDiiAuthorizationPolicy'/);
  assert.match(worker, /'dii-authorization-policy'/);
  assert.match(worker, /DII_AUTHORIZATION_POLICY_VERSION_CONFLICT/);
  assert.match(worker, /DII_AUTHORIZATION_POLICY_SUBJECT_INVALID/);
  assert.match(worker, /ALL_PERMISSIONS\.includes\(rule\.permission\)/);
  assert.ok(worker.includes('dii.authorization-policy.updated'));
  const routeOperations = worker.slice(worker.indexOf('const DII_IDENTITY_STATE_OPERATIONS'), worker.indexOf('const TENANT'));
  assert.ok(routeOperations.includes('updateDiiAuthorizationPolicy'));
  assert.ok(worker.includes("contractVersion: '0.4.0'"));
});


test('DII State Authority resolves immutable person and service subject references', () => {
  assert.match(worker, /case 'resolveDiiSubjectReference'/);
  assert.match(worker, /state_records_dii_identity_subject_ref/);
  assert.match(worker, /principalType: 'person'/);
  assert.match(worker, /principalType: 'service'/);
  assert.match(worker, /DII_SUBJECT_REFERENCE_LOOKUP_INVALID/);
  const routeOperations = worker.slice(worker.indexOf('const DII_IDENTITY_STATE_OPERATIONS'), worker.indexOf('const TENANT'));
  assert.ok(routeOperations.includes('resolveDiiSubjectReference'));
});

test('DII client/resource bindings and authorization replay state are durable and isolated', () => {
  for (const operation of [
    'bindDiiClientResource','resolveDiiClientResourceContext','revokeDiiClientResource',
    'consumeDiiAuthorizationReplay','pruneDiiAuthorizationReplay',
  ]) {
    assert.ok(worker.includes(`case '${operation}'`), operation + ' must be implemented');
    assert.match(worker, new RegExp(`DII_IDENTITY_STATE_OPERATIONS = new Set\\([\\s\\S]*?'${operation}'`),
      operation + ' must be isolated to the DII identity-state route');
  }
  assert.match(worker, /dii-client-resource-binding/);
  assert.match(worker, /dii-mas-request-replay/);
  assert.match(worker, /DII_CLIENT_RESOURCE_BINDING_OWNER_NOT_AUTHORIZED/);
  assert.match(worker, /DII_CLIENT_RESOURCE_VERSION_CONFLICT/);
  assert.match(worker, /DII_AUTHORIZATION_REPLAY_INPUT_INVALID/);
  assert.match(worker, /input\.signatureExpires <= nowSeconds\(\)/);
  assert.match(worker, /this\.ctx\.storage\.transactionSync\(\(\) => \{/);
  assert.match(worker, /validHttpsResourceUri/);
});

test('MAS registration and subject resolution use the dedicated DII identity-state route', () => {
  const start = worker.indexOf('const DII_IDENTITY_STATE_OPERATIONS = new Set([');
  const end = worker.indexOf('\\n]);', start);
  assert.ok(start >= 0 && end > start);
  const route = worker.slice(start, end);
  for (const operation of ['registerMasIdentity','resolveMasIdentity','consumeMasServiceNonce']) {
    assert.ok(route.includes(`'${operation}'`), operation + ' must use the dedicated DII route');
  }
  assert.match(worker, /state_records_mas_identity_email/);
  assert.match(worker, /state_records_dii_identity_email/);
  assert.match(worker, /json_extract\\(value_json, '\$\\.identity\\.email'\\)/);
  assert.match(worker, /duplicateEmail/);
  assert.match(worker, /identity\\.email !== identity\\.email\\.trim\\(\\)\\.toLowerCase\\(\\)/);
});
