import {
  DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION,
  DII_IDENTITY_STATE_AUTHORITY_GUARANTEES,
  assertNoMasAuthenticationMaterial,
} from './dii-identity-state-authority-contract.mjs';

const PATH = '/internal/dii-state-authority/v1/dii/identity-state/';
const OPERATIONS = Object.freeze([
  'healthCheckDiiIdentityState','createOrRecoverDiiIdentity','getDiiIdentity','updateDiiIdentityProfile',
  'createDiiOrganisation','getDiiOrganisation','listDiiOrganisationsForIdentity','getDiiOrganisationMembers',
  'addDiiOrganisationMember','updateDiiOrganisationMemberRole','removeDiiOrganisationMember','bindDiiProofingDecision',
  'transitionDiiIdentityStatus','claimDiiLifecycleOutbox','completeDiiLifecycleOutbox',
  'appendDiiAuditReceipt','readDiiAuditHistory','verifyDiiAuditHistory',
  'exportDiiIdentity','deleteDiiIdentity',
  'createDiiApplicationMetadata','getDiiApplicationMetadata','listDiiApplicationMetadataForOrganisation',
  'updateDiiApplicationMetadata','revokeDiiApplicationMetadata',
  'createDiiServiceIdentityMetadata','getDiiServiceIdentityMetadata',
  'listDiiServiceIdentityMetadataForOrganisation','updateDiiServiceIdentityMetadata',
  'revokeDiiServiceIdentityMetadata','getDiiAuthorizationPolicy','updateDiiAuthorizationPolicy','resolveDiiSubjectReference','bindDiiClientResource','resolveDiiClientResourceContext','revokeDiiClientResource','consumeDiiAuthorizationReplay','pruneDiiAuthorizationReplay',
]);
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function originOnly(value) {
  let url;
  try { url = new URL(value); } catch { throw new TypeError('DII State Authority endpoint is invalid.'); }
  if (url.protocol !== 'https:' || url.username || url.password ||
      (url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
    throw new TypeError('DII State Authority endpoint must be an HTTPS origin.');
  }
  return url.origin;
}

async function boundedJson(response, maxBytes = 65536) {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|$)/i.test(contentType)) {
    await response.body?.cancel();
    throw new Error('DII State Authority returned an invalid content type.');
  }
  const declared = response.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    await response.body?.cancel();
    throw new Error('DII State Authority response exceeded its limit.');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('DII State Authority returned an empty response.');
  const chunks = [];
  let size = 0;
  let complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) { complete = true; break; }
      size += value.byteLength;
      if (size > maxBytes) { value.fill(0); throw new Error('DII State Authority response exceeded its limit.'); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
    finally { bytes.fill(0); }
  } finally {
    if (!complete) try { await reader.cancel(); } catch {}
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}

function assertTenant(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      typeof input.tenantId !== 'string' || !TENANT.test(input.tenantId)) {
    throw new TypeError('DII State Authority tenant context is invalid.');
  }
}

function validIdentityProfileResult(value) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).every(key => ['displayName','primaryEmail','locale','preferredName'].includes(key)) &&
    typeof value.displayName === 'string' && value.displayName.length >= 1 &&
    value.displayName.length <= 120 && value.displayName.trim() === value.displayName &&
    !/[\u0000-\u001f\u007f]/.test(value.displayName);
}

function assertAuditVerificationResult(result, { tenantId, receiptId }) {
  const validDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const validSignature = value => typeof value === 'string' && /^[A-Za-z0-9_-]{86}$/.test(value);
  const validKeyId = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value);
  const validCheckpoint = value => value && typeof value === 'object' && !Array.isArray(value) &&
    value.version === 1 && value.tenantId === tenantId &&
    Number.isSafeInteger(value.treeSize) && value.treeSize > 0 &&
    validDigest(value.rootHash) && Number.isSafeInteger(value.issuedAt) && value.issuedAt > 0 &&
    validKeyId(value.keyId) && validSignature(value.signature);
  if (!result || typeof result !== 'object' || Array.isArray(result) ||
      !result.proof || typeof result.proof !== 'object' ||
      !result.inclusionProof || typeof result.inclusionProof !== 'object' ||
      !validCheckpoint(result.checkpoint) || !validCheckpoint(result.inclusionProof.checkpoint) ||
      JSON.stringify(result.checkpoint) !== JSON.stringify(result.inclusionProof.checkpoint) ||
      !Array.isArray(result.consistencyPath) || result.consistencyPath.length > 64 ||
      result.consistencyPath.some(value => !validDigest(value))) {
    throw new Error('DII audit verification response is invalid.');
  }
  const proof = result.proof;
  const inclusion = result.inclusionProof;
  const leaf = inclusion.leaf;
  if (proof.version !== 1 || proof.tenantId !== tenantId || proof.receiptId !== receiptId ||
      !validDigest(proof.digest) || !validKeyId(proof.keyId) ||
      !Number.isSafeInteger(proof.issuedAt) || proof.issuedAt < 1 || !validSignature(proof.signature) ||
      !leaf || typeof leaf !== 'object' || Array.isArray(leaf) ||
      leaf.version !== 1 || leaf.tenantId !== tenantId || leaf.receiptId !== receiptId ||
      leaf.digest !== proof.digest || !Number.isSafeInteger(leaf.sequence) || leaf.sequence < 1 ||
      !Number.isSafeInteger(leaf.createdAt) || leaf.createdAt < 1 ||
      proof.issuedAt !== leaf.createdAt || inclusion.checkpoint.issuedAt < leaf.createdAt ||
      inclusion.leafIndex !== leaf.sequence - 1 ||
      inclusion.checkpoint.treeSize < leaf.sequence ||
      !Array.isArray(inclusion.inclusionPath) || inclusion.inclusionPath.length > 64 ||
      inclusion.inclusionPath.some(value => !validDigest(value))) {
    throw new Error('DII audit verification response is invalid.');
  }
  return result;
}


export function createDiiIdentityStateAuthorityClient({
  endpoint, serviceToken, fetchImpl = globalThis.fetch, timeoutMs = 5000,
} = {}) {
  const origin = originOnly(endpoint);
  if (typeof serviceToken !== 'string' || serviceToken.length < 32 || serviceToken.length > 4096 ||
      typeof fetchImpl !== 'function' || !Number.isInteger(timeoutMs) ||
      timeoutMs < 100 || timeoutMs > 15000) {
    throw new TypeError('DII State Authority client configuration is invalid.');
  }

  async function call(operation, input) {
    if (!OPERATIONS.includes(operation)) throw new TypeError('Unsupported DII State Authority operation.');
    assertTenant(input);
    let body;
    try { body = JSON.stringify(input); }
    catch { throw new TypeError('DII State Authority request is not serializable.'); }
    if (typeof body !== 'string') {
      throw new TypeError('DII State Authority request is not serializable.');
    }
    if (new TextEncoder().encode(body).byteLength > 32768) {
      throw new TypeError('DII State Authority request exceeded its size limit.');
    }
    const response = await fetchImpl(new URL(PATH + operation, origin), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + serviceToken,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('DII State Authority request failed.');
    }
    const envelope = await boundedJson(response);
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) ||
        envelope.ok !== true || !Object.hasOwn(envelope, 'result')) {
      throw new Error('DII State Authority response envelope is invalid.');
    }
    return envelope.result;
  }

  const client = {
    contractVersion: DII_IDENTITY_STATE_AUTHORITY_CONTRACT_VERSION,
    guarantees: Object.freeze(Object.fromEntries(
      DII_IDENTITY_STATE_AUTHORITY_GUARANTEES.map(guarantee => [guarantee, false]),
    )),
    async healthCheck(tenantId) {
      const result = await call('healthCheckDiiIdentityState', { tenantId });
      if (!result || result.status !== 'degraded' && result.status !== 'ready' ||
          typeof result.contractVersion !== 'string' || !result.guarantees || !Array.isArray(result.blockers)) {
        throw new Error('DII State Authority health response is invalid.');
      }
      return result;
    },
    async createOrRecoverIdentity(input) {
      assertNoMasAuthenticationMaterial(input);
      const result = await call('createOrRecoverDiiIdentity', input);
      if (!result || !['created','already_processed','conflict'].includes(result.status) ||
          result.identityId !== input.identityId) throw new Error('DII identity registration response is invalid.');
      if (result.status !== 'conflict' &&
          (typeof result.subjectRef !== 'string' || !Number.isSafeInteger(result.statusVersion))) {
        throw new Error('DII identity reference response is invalid.');
      }
      return result;
    },
    async getIdentity(input) {
      const result = await call('getDiiIdentity', input);
      if (!result || !['not_found','active','suspended'].includes(result.status)) {
        throw new Error('DII identity lookup response is invalid.');
      }
      return result;
    },
    async updateProfile(input) {
      const result = await call('updateDiiIdentityProfile', input);
      if (!result || result.updated !== true || result.identityId !== input.identityId ||
          !validIdentityProfileResult(result.profile) || !Number.isSafeInteger(result.profileVersion) ||
          result.profileVersion < 2) {
        throw new Error('DII identity profile update response is invalid.');
      }
      return result;
    },
    async createApplicationMetadata(input) {
      const result = await call('createDiiApplicationMetadata', input);
      if (!result || result.created !== true || result.application?.applicationId !== input.application?.applicationId ||
          result.application.status !== 'active' || result.application.version !== 1 ||
          Object.keys(result.application).some(key => /secret|credential|password|tokenHash/i.test(key))) {
        throw new Error('DII application metadata creation response is invalid.');
      }
      return result;
    },
    async getApplicationMetadata(input) {
      const result = await call('getDiiApplicationMetadata', input);
      if (!result || !['found','not_found'].includes(result.status) ||
          (result.status === 'found' && !result.application)) {
        throw new Error('DII application metadata lookup response is invalid.');
      }
      return result;
    },
    async listApplicationMetadataForOrganisation(input) {
      const result = await call('listDiiApplicationMetadataForOrganisation', input);
      if (!result || !Array.isArray(result.applications)) {
        throw new Error('DII application metadata list response is invalid.');
      }
      return result;
    },
    async updateApplicationMetadata(input) {
      const result = await call('updateDiiApplicationMetadata', input);
      if (!result || result.updated !== true || result.application?.applicationId !== input.applicationId ||
          !Number.isSafeInteger(result.application.version) || result.application.version <= input.expectedVersion) {
        throw new Error('DII application metadata update response is invalid.');
      }
      return result;
    },
    async revokeApplicationMetadata(input) {
      const result = await call('revokeDiiApplicationMetadata', input);
      if (!result || result.revoked !== true || !Number.isSafeInteger(result.version) ||
          !Number.isSafeInteger(result.tokenVersion)) {
        throw new Error('DII application metadata revocation response is invalid.');
      }
      return result;
    },
    async createServiceIdentityMetadata(input) {
      const result = await call('createDiiServiceIdentityMetadata', input);
      if (!result || result.created !== true || result.serviceIdentity?.serviceIdentityId !== input.serviceIdentity?.serviceIdentityId ||
          result.serviceIdentity.status !== 'active' || result.serviceIdentity.version !== 1 ||
          Object.keys(result.serviceIdentity).some(key => /secret|credential|password|token/i.test(key))) {
        throw new Error('DII service identity metadata creation response is invalid.');
      }
      return result;
    },
    async getServiceIdentityMetadata(input) {
      const result = await call('getDiiServiceIdentityMetadata', input);
      if (!result || !['found','not_found'].includes(result.status) ||
          (result.status === 'found' && !result.serviceIdentity)) {
        throw new Error('DII service identity metadata lookup response is invalid.');
      }
      return result;
    },
    async listServiceIdentityMetadataForOrganisation(input) {
      const result = await call('listDiiServiceIdentityMetadataForOrganisation', input);
      if (!result || !Array.isArray(result.serviceIdentities)) {
        throw new Error('DII service identity metadata list response is invalid.');
      }
      return result;
    },
    async updateServiceIdentityMetadata(input) {
      const result = await call('updateDiiServiceIdentityMetadata', input);
      if (!result || result.updated !== true ||
          result.serviceIdentity?.serviceIdentityId !== input.serviceIdentityId ||
          !Number.isSafeInteger(result.serviceIdentity.version) ||
          result.serviceIdentity.version <= input.expectedVersion) {
        throw new Error('DII service identity metadata update response is invalid.');
      }
      return result;
    },
    async revokeServiceIdentityMetadata(input) {
      const result = await call('revokeDiiServiceIdentityMetadata', input);
      if (!result || result.revoked !== true || !Number.isSafeInteger(result.version)) {
        throw new Error('DII service identity metadata revocation response is invalid.');
      }
      return result;
    },
    async bindClientResource(input) {
      const result = await call('bindDiiClientResource', input);
      if (!result || result.bound !== true || !result.binding ||
          result.binding.clientId !== input.clientId || result.binding.audience !== input.audience ||
          result.binding.resource !== input.resource || result.binding.tenantId !== input.tenantId) {
        throw new Error('DII client-resource binding response is invalid.');
      }
      return result;
    },
    async resolveClientResourceContext(input) {
      const result = await call('resolveDiiClientResourceContext', input);
      if (!result || !['active','disabled','not_found'].includes(result.status)) {
        throw new Error('DII client-resource context response is invalid.');
      }
      if (result.status === 'active' &&
          (result.tenantId !== input.tenantId || result.authorityId !== input.authorityId ||
            result.clientId !== input.clientId || result.audience !== input.audience ||
            result.resource !== input.resource || typeof result.organisationId !== 'string')) {
        throw new Error('DII client-resource context scope is invalid.');
      }
      return result;
    },
    async revokeClientResource(input) {
      const result = await call('revokeDiiClientResource', input);
      if (!result || result.revoked !== true || !Number.isSafeInteger(result.version)) {
        throw new Error('DII client-resource revocation response is invalid.');
      }
      return result;
    },
    async consumeAuthorizationReplay(input) {
      const result = await call('consumeDiiAuthorizationReplay', input);
      if (!result || typeof result.consumed !== 'boolean' ||
          !['consumed','replay','expired'].includes(result.reason)) {
        throw new Error('DII authorization replay response is invalid.');
      }
      return result;
    },
    async pruneAuthorizationReplay(input) {
      const result = await call('pruneDiiAuthorizationReplay', input);
      if (!result || !Number.isSafeInteger(result.pruned) || result.pruned < 0) {
        throw new Error('DII authorization replay pruning response is invalid.');
      }
      return result;
    },
    async resolveSubjectReference(input) {
      const result = await call('resolveDiiSubjectReference', input);
      if (!result || !['active','disabled','not_found','ambiguous'].includes(result.status)) {
        throw new Error('DII subject-reference resolution response is invalid.');
      }
      if (result.status === 'active' &&
          (result.tenantId !== input.tenantId || result.subjectRef !== input.subjectRef ||
            !['person','service'].includes(result.principalType) ||
            (result.principalType === 'person' && (typeof result.identityId !== 'string' || typeof result.serviceIdentityId === 'string')) ||
            (result.principalType === 'service' && (typeof result.serviceIdentityId !== 'string' || result.serviceIdentityId !== input.subjectRef || typeof result.identityId === 'string')))) {
        throw new Error('DII subject-reference resolution scope is invalid.');
      }
      if (result.status !== 'active' && Object.hasOwn(result, 'subjectRef')) {
        throw new Error('Inactive DII subject-reference resolution disclosed a subject reference.');
      }
      return result;
    },
    async getAuthorizationPolicy(input) {
      const result = await call('getDiiAuthorizationPolicy', input);
      if (!result || !['found','not_found'].includes(result.status) ||
          (result.status === 'found' && (!result.policy || !Number.isSafeInteger(result.policy.version)))) {
        throw new Error('DII authorization policy lookup response is invalid.');
      }
      return result;
    },
    async updateAuthorizationPolicy(input) {
      const result = await call('updateDiiAuthorizationPolicy', input);
      if (!result || result.updated !== true || !result.policy ||
          !Number.isSafeInteger(result.policy.version) || result.policy.version <= input.expectedVersion) {
        throw new Error('DII authorization policy update response is invalid.');
      }
      return result;
    },
    async createOrganisation(input) {
      const result = await call('createDiiOrganisation', input);
      if (!result || result.created !== true || !result.organisation ||
          result.organisation.organisationId !== input.organisationId ||
          typeof result.organisation.name !== 'string' || !Number.isSafeInteger(result.organisation.version)) {
        throw new Error('DII organisation creation response is invalid.');
      }
      return result;
    },
    async getOrganisation(input) {
      const result = await call('getDiiOrganisation', input);
      if (!result || !['found','not_found'].includes(result.status) ||
          (result.status === 'found' && !result.organisation)) {
        throw new Error('DII organisation lookup response is invalid.');
      }
      return result;
    },
    async listOrganisationsForIdentity(input) {
      const result = await call('listDiiOrganisationsForIdentity', input);
      if (!result || !Array.isArray(result.organisations) ||
          result.organisations.some(value => !value || typeof value.organisationId !== 'string')) {
        throw new Error('DII organisation list response is invalid.');
      }
      return result;
    },
    async getOrganisationMembers(input) {
      const result = await call('getDiiOrganisationMembers', input);
      if (!result || !Array.isArray(result.members) &&
          result.status !== 'not_found') throw new Error('DII organisation members response is invalid.');
      return result;
    },
    async addOrganisationMember(input) {
      const result = await call('addDiiOrganisationMember', input);
      if (!result || result.added !== true || result.member?.identityId !== input.identityId) {
        throw new Error('DII organisation membership response is invalid.');
      }
      return result;
    },
    async updateOrganisationMemberRole(input) {
      const result = await call('updateDiiOrganisationMemberRole', input);
      if (!result || result.updated !== true || result.member?.role !== input.role ||
          !Number.isSafeInteger(result.version)) throw new Error('DII organisation role response is invalid.');
      return result;
    },
    async removeOrganisationMember(input) {
      const result = await call('removeDiiOrganisationMember', input);
      if (!result || result.removed !== true || !Number.isSafeInteger(result.version)) {
        throw new Error('DII organisation removal response is invalid.');
      }
      return result;
    },
    async bindProofingDecision(input) {
      assertNoMasAuthenticationMaterial(input);
      const result = await call('bindDiiProofingDecision', input);
      if (!result || result.bound !== true || !Number.isSafeInteger(result.proofingVersion)) {
        throw new Error('DII proofing response is invalid.');
      }
      return result;
    },
    async transitionIdentityStatus(input) {
      const result = await call('transitionDiiIdentityStatus', input);
      if (!result || !['active','suspended','deleted'].includes(result.status) ||
          !Number.isSafeInteger(result.statusVersion) ||
          !(result.lifecycleEventId === null || typeof result.lifecycleEventId === 'string')) {
        throw new Error('DII lifecycle response is invalid.');
      }
      return result;
    },
    async claimLifecycleOutbox(input) {
      const result = await call('claimDiiLifecycleOutbox', input);
      if (!result || !Array.isArray(result.events) || result.events.length > 25) {
        throw new Error('DII lifecycle outbox response is invalid.');
      }
      return result;
    },
    async completeLifecycleOutbox(input) {
      const result = await call('completeDiiLifecycleOutbox', input);
      if (!result || typeof result.completed !== 'boolean') {
        throw new Error('DII lifecycle acknowledgement is invalid.');
      }
      return result;
    },
    async appendAuditReceipt(input) {
      const result = await call('appendDiiAuditReceipt', input);
      if (!result || typeof result.receiptId !== 'string' ||
          typeof result.integrityProof !== 'string' || !Number.isSafeInteger(result.sequence)) {
        throw new Error('DII audit receipt response is invalid.');
      }
      return result;
    },
    async readAuditHistory(input) {
      const result = await call('readDiiAuditHistory', input);
      if (!result || !Array.isArray(result.events)) throw new Error('DII audit history response is invalid.');
      return result;
    },
    async verifyAuditHistory(input) {
      assertTenant(input);
      if (typeof input.receiptId !== 'string' || input.receiptId.length < 1 || input.receiptId.length > 256) {
        throw new TypeError('DII audit receipt reference is invalid.');
      }
      const result = await call('verifyDiiAuditHistory', input);
      return assertAuditVerificationResult(result, input);
    },
    async exportIdentity(input) {
      const result = await call('exportDiiIdentity', input);
      if (!result || result.format !== 'dii-identity-export-v1' || !result.identity) {
        throw new Error('DII identity export response is invalid.');
      }
      return result;
    },
    async deleteIdentity(input) {
      const result = await call('deleteDiiIdentity', input);
      if (!result || result.deleted !== true || typeof result.identityId !== 'string') {
        throw new Error('DII identity deletion response is invalid.');
      }
      return result;
    },
  };
  return Object.freeze(client);
}
