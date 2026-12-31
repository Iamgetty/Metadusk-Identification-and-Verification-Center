import { DurableObject } from 'cloudflare:workers';
import { createPortableAuditMerkleIndex } from '../src/portable-audit-merkle-index.mjs';
import { qualifyDiiSigner } from './dii-signer-qualification.mjs';
import { safeStateAuthorityErrorCode } from './dii-state-authority-error-code.mjs';
import { assertNoMasAuthenticationMaterial } from '../src/dii-identity-state-authority-contract.mjs';
import { ALL_PERMISSIONS } from '../src/permissions.mjs';

const CONTRACT_VERSION = '1.2.0';
const AUDITED_OPERATIONS = new Set([
  'registerCredential', 'registerMasIdentity', 'consumeMasServiceNonce', 'consumeHolderChallenge', 'revokeCredential', 'recoverCredential',
  'rotateHolderKey', 'revokeAllSessions', 'appendAuditEvent', 'exportIdentity', 'deleteIdentity',
  'createOrRecoverDiiIdentity', 'updateDiiIdentityProfile', 'createDiiOrganisation', 'addDiiOrganisationMember', 'updateDiiOrganisationMemberRole', 'removeDiiOrganisationMember', 'bindDiiProofingDecision', 'transitionDiiIdentityStatus',
  'appendDiiAuditReceipt', 'exportDiiIdentity', 'deleteDiiIdentity',
  'createDiiApplicationMetadata', 'updateDiiApplicationMetadata', 'revokeDiiApplicationMetadata',
  'createDiiServiceIdentityMetadata', 'updateDiiServiceIdentityMetadata', 'revokeDiiServiceIdentityMetadata',
  'updateDiiAuthorizationPolicy','bindDiiClientResource','revokeDiiClientResource',
]);
const OPERATIONS = new Set([
  'healthCheck','registerCredential','registerMasIdentity','resolveMasIdentity','consumeMasServiceNonce','getCredentialStatus','createHolderChallenge',
  'consumeHolderChallenge','revokeCredential','recoverCredential','rotateHolderKey',
  'revokeAllSessions','appendAuditEvent','readAuditHistory','verifyAuditHistory',
  'exportIdentity','deleteIdentity','createOAuthState','consumeOAuthState',
  'createAuthorizationCode','redeemAuthorizationCode','recordIssuedToken',
  'isTokenRevoked','revokeToken','getConsent','saveConsent','revokeConsent',
  'listConsents','createOidcSession','getOidcSession','deleteOidcSession',
  'saveOidcIdentity','getOidcIdentity',
  'healthCheckDiiIdentityState','createOrRecoverDiiIdentity','getDiiIdentity','updateDiiIdentityProfile',
  'createDiiOrganisation','getDiiOrganisation','listDiiOrganisationsForIdentity','getDiiOrganisationMembers',
  'addDiiOrganisationMember','updateDiiOrganisationMemberRole','removeDiiOrganisationMember','bindDiiProofingDecision',
  'transitionDiiIdentityStatus','claimDiiLifecycleOutbox','completeDiiLifecycleOutbox',
  'appendDiiAuditReceipt','readDiiAuditHistory','verifyDiiAuditHistory',
  'exportDiiIdentity','deleteDiiIdentity',
  'createDiiApplicationMetadata','getDiiApplicationMetadata','listDiiApplicationMetadataForOrganisation',
  'updateDiiApplicationMetadata','revokeDiiApplicationMetadata',
  'createDiiServiceIdentityMetadata','getDiiServiceIdentityMetadata','listDiiServiceIdentityMetadataForOrganisation','resolveDiiSubjectReference','bindDiiClientResource','resolveDiiClientResourceContext','revokeDiiClientResource','consumeDiiAuthorizationReplay','pruneDiiAuthorizationReplay',
  'updateDiiServiceIdentityMetadata','revokeDiiServiceIdentityMetadata','getDiiAuthorizationPolicy','updateDiiAuthorizationPolicy',
  'bindDiiClientResource','resolveDiiClientResourceContext','revokeDiiClientResource',
  'consumeDiiAuthorizationReplay','pruneDiiAuthorizationReplay',
]);
const DII_IDENTITY_STATE_OPERATIONS = new Set([
  'healthCheckDiiIdentityState','createOrRecoverDiiIdentity','getDiiIdentity','updateDiiIdentityProfile',
  'createDiiOrganisation','getDiiOrganisation','listDiiOrganisationsForIdentity','getDiiOrganisationMembers',
  'addDiiOrganisationMember','updateDiiOrganisationMemberRole','removeDiiOrganisationMember',
  'createDiiApplicationMetadata','getDiiApplicationMetadata','listDiiApplicationMetadataForOrganisation',
  'updateDiiApplicationMetadata','revokeDiiApplicationMetadata',
  'createDiiServiceIdentityMetadata','getDiiServiceIdentityMetadata','listDiiServiceIdentityMetadataForOrganisation','resolveDiiSubjectReference',
  'updateDiiServiceIdentityMetadata','revokeDiiServiceIdentityMetadata','getDiiAuthorizationPolicy','updateDiiAuthorizationPolicy',
  'bindDiiProofingDecision',
  'transitionDiiIdentityStatus','claimDiiLifecycleOutbox','completeDiiLifecycleOutbox',
  'appendDiiAuditReceipt','readDiiAuditHistory','verifyDiiAuditHistory',
  'exportDiiIdentity','deleteDiiIdentity',
  'bindDiiClientResource',
  'resolveDiiClientResourceContext',
  'revokeDiiClientResource',
  'consumeDiiAuthorizationReplay',
  'pruneDiiAuthorizationReplay',
  'registerMasIdentity',
  'resolveMasIdentity',
  'consumeMasServiceNonce',
]);
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const ID = /^[A-Za-z0-9_-]{16,128}$/;
const nowSeconds = () => Math.floor(Date.now() / 1000);
const json = value => JSON.stringify(value);
const parse = value => {
  try { return JSON.parse(value); } catch { return null; }
};
const digest = async value => {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(bytes)].map(v => v.toString(16).padStart(2, '0')).join('');
};
const randomToken = (bytes = 32) => {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  let binary = '';
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};
const validObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const onlyKeys = (value, keys) => validObject(value) && Object.keys(value).every(key => keys.includes(key));
const validOpaqueRef = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$/.test(value);
const validHttpsResourceUri = value => {
  if (typeof value !== 'string' || value.length < 1 || value.length > 512 || value.trim() !== value) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash && (url.href === value || url.origin === value);
  } catch { return false; }
};
const validIdentityProfile = value => onlyKeys(value, ['displayName', 'primaryEmail', 'locale', 'preferredName']) &&
  Object.keys(value).length > 0 &&
  Object.entries(value).every(([key, item]) => typeof item === 'string' && item.length <=
    (key === 'primaryEmail' ? 254 : key === 'displayName' ? 120 : 64) &&
    item.trim() === item && !/[\u0000-\u001f\u007f]/.test(item) &&
    (key !== 'primaryEmail' || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(item)));
function validPublicHolderJwk(value) {
  if (!validObject(value) ||
      Object.keys(value).some(key => !['kty', 'crv', 'x', 'y', 'use', 'alg', 'kid'].includes(key))) return false;
  if (value.kty === 'OKP' && value.crv === 'Ed25519' &&
      typeof value.x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.x) &&
      value.y === undefined) return true;
  return value.kty === 'EC' && value.crv === 'P-256' &&
    typeof value.x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.x) &&
    typeof value.y === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.y);
}
const encodeBase64Url = value => {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};

async function readBoundedJsonResponse(response, maxBytes = 65536) {
  const declared = response.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    await response.body?.cancel();
    throw new Error('REMOTE_RESPONSE_TOO_LARGE');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('REMOTE_RESPONSE_MISSING');
  const chunks = [];
  let size = 0, complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) { complete = true; break; }
      size += value.byteLength;
      if (size > maxBytes) { value.fill(0); throw new Error('REMOTE_RESPONSE_TOO_LARGE'); }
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

export class DiiTenantState extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.auditSyncPromise = Promise.resolve();
    ctx.blockConcurrencyWhile(async () => {
      const sql = ctx.storage.sql;
      sql.exec('CREATE TABLE IF NOT EXISTS tenant_metadata (tenant_id TEXT PRIMARY KEY)');
      sql.exec('CREATE TABLE IF NOT EXISTS state_records (' +
        'kind TEXT NOT NULL, record_key TEXT NOT NULL, value_json TEXT NOT NULL, expires_at INTEGER, ' +
        'PRIMARY KEY (kind, record_key))');
      sql.exec('CREATE INDEX IF NOT EXISTS state_records_expiry ON state_records (expires_at) WHERE expires_at IS NOT NULL');
      sql.exec("CREATE INDEX IF NOT EXISTS state_records_dii_identity_subject_ref ON state_records (json_extract(value_json, '$.subjectRef')) WHERE kind = 'dii-identity'");
      sql.exec("CREATE INDEX IF NOT EXISTS state_records_mas_identity_email ON state_records (lower(trim(json_extract(value_json, '$.identity.email')))) WHERE kind = 'mas-identity'");
      sql.exec("CREATE INDEX IF NOT EXISTS state_records_dii_identity_email ON state_records (lower(trim(json_extract(value_json, '$.profile.primaryEmail')))) WHERE kind = 'dii-identity'");
      sql.exec('CREATE TABLE IF NOT EXISTS audit_events (' +
        'sequence INTEGER PRIMARY KEY AUTOINCREMENT, receipt_id TEXT NOT NULL UNIQUE, ' +
        'event_type TEXT NOT NULL, subject TEXT, digest TEXT NOT NULL, created_at INTEGER NOT NULL, ' +
        'key_id TEXT NOT NULL, proof_signature TEXT NOT NULL, proof_issued_at INTEGER NOT NULL)');
      sql.exec('CREATE TABLE IF NOT EXISTS audit_merkle_nodes (' +
        'level INTEGER NOT NULL, node_index INTEGER NOT NULL, hash TEXT NOT NULL, ' +
        'PRIMARY KEY (level, node_index))');
      sql.exec('CREATE TABLE IF NOT EXISTS audit_merkle_state (' +
        'id INTEGER PRIMARY KEY CHECK (id = 1), tree_size INTEGER NOT NULL)');
      sql.exec('INSERT OR IGNORE INTO audit_merkle_state (id, tree_size) VALUES (1, 0)');
      sql.exec('CREATE TABLE IF NOT EXISTS idempotency (' +
        'operation TEXT NOT NULL, idempotency_key TEXT NOT NULL, result_json TEXT NOT NULL, ' +
        'created_at INTEGER NOT NULL, PRIMARY KEY (operation, idempotency_key))');
    });
  }

  _get(kind, key) {
    const row = this.ctx.storage.sql.exec(
      'SELECT value_json, expires_at FROM state_records WHERE kind = ? AND record_key = ?',
      kind, key,
    ).toArray()[0];
    if (!row) return null;
    if (row.expires_at !== null && row.expires_at <= nowSeconds()) {
      this.ctx.storage.sql.exec('DELETE FROM state_records WHERE kind = ? AND record_key = ?', kind, key);
      return null;
    }
    return parse(row.value_json);
  }

  _put(kind, key, value, expiresAt = null) {
    this.ctx.storage.sql.exec(
      'INSERT INTO state_records(kind, record_key, value_json, expires_at) VALUES(?,?,?,?) ' +
      'ON CONFLICT(kind, record_key) DO UPDATE SET value_json=excluded.value_json, expires_at=excluded.expires_at',
      kind, key, json(value), expiresAt,
    );
  }

  _delete(kind, key) {
    this.ctx.storage.sql.exec('DELETE FROM state_records WHERE kind = ? AND record_key = ?', kind, key);
  }

  _idempotent(operation, key) {
    if (typeof key !== 'string' || key.length < 8 || key.length > 256) return null;
    const row = this.ctx.storage.sql.exec(
      'SELECT result_json FROM idempotency WHERE operation = ? AND idempotency_key = ?',
      operation, key,
    ).toArray()[0];
    return row ? parse(row.result_json) : null;
  }

  _remember(operation, key, result) {
    if (typeof key === 'string' && key.length >= 8 && key.length <= 256) {
      this.ctx.storage.sql.exec(
        'INSERT INTO idempotency(operation,idempotency_key,result_json,created_at) VALUES(?,?,?,?)',
        operation, key, json(result), nowSeconds(),
      );
    }
  }

  async _signAuditPayload(payload) {
    const secret = this.env.DII_SIGNER_SHARED_SECRET;
    const signer = this.env.DII_SIGNER;
    if (!signer || typeof secret !== 'string' || secret.length < 32 || secret.length > 512) {
      throw new Error('AUDIT_SIGNER_UNAVAILABLE');
    }
    const headers = { 'x-mdi-signer-authorization': secret };
    const healthResponse = await signer.fetch(new Request(
      'https://metadusk-dii-signer/internal/signing/v1/health',
      { method: 'GET', headers, redirect: 'manual' },
    ));
    if (!healthResponse.ok) throw new Error('AUDIT_SIGNER_UNAVAILABLE');
    const health = await readBoundedJsonResponse(healthResponse, 8192);
    if (health?.status !== 'ready' || typeof health.activeKid !== 'string' ||
        !/^[A-Za-z0-9._-]{1,128}$/.test(health.activeKid)) {
      throw new Error('AUDIT_SIGNER_UNAVAILABLE');
    }
    const keyId = health.activeKid;
    const header = encodeBase64Url(json({ alg: 'EdDSA', typ: 'JWT', kid: keyId }));
    const claimsValue = Object.hasOwn(payload, 'receiptId')
      ? {
          version: payload.version, keyId, tenantId: payload.tenantId,
          receiptId: payload.receiptId, digest: payload.digest, issuedAt: payload.issuedAt,
        }
      : {
          version: payload.version, keyId, tenantId: payload.tenantId,
          treeSize: payload.treeSize, rootHash: payload.rootHash, issuedAt: payload.issuedAt,
        };
    const claims = encodeBase64Url(json(claimsValue));
    const signingInput = header + '.' + claims;
    const signResponse = await signer.fetch(new Request(
      'https://metadusk-dii-signer/internal/signing/v1/sign',
      {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: json({ kid: keyId, signingInput }),
        redirect: 'manual',
      },
    ));
    if (!signResponse.ok) throw new Error('AUDIT_SIGNER_UNAVAILABLE');
    const signed = await readBoundedJsonResponse(signResponse, 8192);
    if (signed?.kid !== keyId || typeof signed.signature !== 'string' ||
        !/^[A-Za-z0-9_-]{86}$/.test(signed.signature)) {
      throw new Error('AUDIT_SIGNER_RESPONSE_INVALID');
    }
    return { keyId, signature: signed.signature };
  }

  async _callWitness(operation, input) {
    const endpointValue = this.env.DII_AUDIT_WITNESS_URL;
    const token = this.env.DII_AUDIT_WITNESS_TOKEN;
    if (typeof endpointValue !== 'string' || typeof token !== 'string' || token.length < 32 || token.length > 4096) {
      throw new Error('AUDIT_WITNESS_UNAVAILABLE');
    }
    let endpoint;
    try { endpoint = new URL(endpointValue); } catch { throw new Error('AUDIT_WITNESS_URL_INVALID'); }
    if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
      throw new Error('AUDIT_WITNESS_URL_INVALID');
    }
    const endpointBase = endpoint.toString().replace(/\/+$/g, '') + '/';
    const response = await fetch(new URL('v1/dii/audit-witness/' + operation, endpointBase), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
        accept: 'application/json',
        'cache-control': 'no-store',
      },
      body: json(input),
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('AUDIT_WITNESS_UNAVAILABLE');
    }
    const envelope = await readBoundedJsonResponse(response);
    if (!validObject(envelope) || envelope.ok !== true || !Object.hasOwn(envelope, 'result')) {
      throw new Error('AUDIT_WITNESS_RESPONSE_INVALID');
    }
    return envelope.result;
  }

  async verifyAuditReceipt(tenantId, receiptId) {
    return this._verifyAuditHistory({ tenantId, receiptId });
  }

  _merkleIndex() {
    const sql = this.ctx.storage.sql;
    return createPortableAuditMerkleIndex({
      readNode: async (level, nodeIndex) => {
        const row = sql.exec(
          'SELECT hash FROM audit_merkle_nodes WHERE level = ? AND node_index = ?',
          level, nodeIndex,
        ).toArray()[0];
        return row?.hash ?? null;
      },
      writeNodes: async (nodes, treeSize) => {
        this.ctx.storage.transactionSync(() => {
          for (const node of nodes) {
            sql.exec(
              'INSERT INTO audit_merkle_nodes (level, node_index, hash) VALUES (?, ?, ?)',
              node.level, node.index, node.hash,
            );
          }
          sql.exec('UPDATE audit_merkle_state SET tree_size = ? WHERE id = 1', treeSize);
        });
      },
      readSize: async () => {
        const row = sql.exec('SELECT tree_size FROM audit_merkle_state WHERE id = 1').toArray()[0];
        return row?.tree_size ?? 0;
      },
    });
  }

  async _syncAuditMerkle(tenantId) {
    const index = this._merkleIndex();
    const sql = this.ctx.storage.sql;
    while (true) {
      const size = await index.size();
      const rows = sql.exec(
        'SELECT sequence,receipt_id,digest,created_at FROM audit_events ' +
        'WHERE sequence > ? ORDER BY sequence ASC LIMIT 100',
        size,
      ).toArray();
      if (rows.length === 0) break;
      for (const row of rows) {
        if (row.sequence !== (await index.size()) + 1 ||
            typeof row.receipt_id !== 'string' || !/^[a-f0-9]{64}$/.test(row.digest) ||
            !Number.isSafeInteger(row.created_at) || row.created_at < 1) {
          throw new Error('AUDIT_EVENT_CORRUPT');
        }
        // audit_events predates the explicit leaf-version field. Its canonical
        // digest has always used version 1, so restore that version only when
        // rebuilding the Merkle index from this legacy, versionless SQL row.
        await index.append({
          version: 1, tenantId, receiptId: row.receipt_id, sequence: row.sequence,
          digest: row.digest, createdAt: row.created_at,
        });
      }
    }
    return index;
  }

  async _verifyAuditHistory({ tenantId, receiptId }) {
    if (typeof receiptId !== 'string' || receiptId.length < 1 || receiptId.length > 256) {
      throw new Error('AUDIT_RECEIPT_ID_INVALID');
    }
    const index = await this._syncAuditMerkle(tenantId);
    const target = this.ctx.storage.sql.exec(
      'SELECT sequence,receipt_id,digest,created_at,key_id,proof_signature,proof_issued_at ' +
      'FROM audit_events WHERE receipt_id = ?',
      receiptId,
    ).toArray()[0];
    if (!target) throw new Error('AUDIT_RECEIPT_NOT_FOUND');
    if (!Number.isSafeInteger(target.sequence) || target.sequence < 1 ||
        !/^[a-f0-9]{64}$/.test(target.digest) ||
        !Number.isSafeInteger(target.created_at) || target.created_at < 1 ||
        typeof target.key_id !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(target.key_id) ||
        !/^[A-Za-z0-9_-]{86}$/.test(target.proof_signature) ||
        !Number.isSafeInteger(target.proof_issued_at)) {
      throw new Error('AUDIT_EVENT_CORRUPT');
    }
    const treeSize = await index.size();
    if (treeSize < 1 || target.sequence > treeSize) throw new Error('AUDIT_MERKLE_STATE_INVALID');
    const rootHash = await index.root(treeSize);
    const checkpointBase = {
      version: 1, tenantId, treeSize, rootHash, issuedAt: nowSeconds(),
    };
    const signedCheckpoint = await this._signAuditPayload(checkpointBase);
    const checkpoint = {
      ...checkpointBase, keyId: signedCheckpoint.keyId, signature: signedCheckpoint.signature,
    };
    let existing = await this._callWitness('read', { tenantId });
    if (existing === null && treeSize > 1) {
      const firstRootHash = await index.root(1);
      const firstBase = {
        version: 1, tenantId, treeSize: 1, rootHash: firstRootHash, issuedAt: nowSeconds(),
      };
      const firstSignature = await this._signAuditPayload(firstBase);
      const firstCheckpoint = {
        ...firstBase, keyId: firstSignature.keyId, signature: firstSignature.signature,
      };
      const bootstrap = await this._callWitness('advance', {
        tenantId, expectedTreeSize: 0, expectedRootHash: null,
        checkpoint: firstCheckpoint, consistencyPath: [],
      });
      existing = bootstrap?.advanced === true
        ? firstCheckpoint
        : await this._callWitness('read', { tenantId });
      if (!validObject(existing) || existing.tenantId !== tenantId ||
          !Number.isSafeInteger(existing.treeSize) || existing.treeSize < 1 ||
          existing.treeSize > treeSize ||
          existing.rootHash !== await index.root(existing.treeSize)) {
        throw new Error('AUDIT_WITNESS_BOOTSTRAP_FAILED');
      }
    }
    let consistencyPath = [];
    if (existing !== null) {
      if (!validObject(existing) || existing.tenantId !== tenantId ||
          !Number.isSafeInteger(existing.treeSize) || existing.treeSize < 1 ||
          existing.treeSize > treeSize) {
        throw new Error('AUDIT_WITNESS_STATE_INVALID');
      }
      if (existing.treeSize === treeSize) {
        if (existing.rootHash !== rootHash) throw new Error('AUDIT_WITNESS_FORK_DETECTED');
      } else {
        consistencyPath = await index.consistencyPath(existing.treeSize, treeSize);
      }
    }
    const inclusionPath = await index.inclusionPath(treeSize, target.sequence - 1);
    const witnessed = await this._callWitness('advance', {
      tenantId,
      expectedTreeSize: existing?.treeSize ?? 0,
      expectedRootHash: existing?.rootHash ?? null,
      checkpoint,
      consistencyPath,
    });
    if (witnessed?.advanced !== true || witnessed.treeSize !== checkpoint.treeSize ||
        witnessed.rootHash !== checkpoint.rootHash) {
      throw new Error('AUDIT_WITNESS_ADVANCE_FAILED');
    }
    return {
      proof: {
        version: 1, keyId: target.key_id, tenantId, receiptId: target.receipt_id,
        digest: target.digest, issuedAt: target.proof_issued_at, signature: target.proof_signature,
      },
      inclusionProof: {
        checkpoint,
        leaf: {
          version: 1, tenantId, receiptId: target.receipt_id, sequence: target.sequence,
          digest: target.digest, createdAt: target.created_at,
        },
        leafIndex: target.sequence - 1,
        inclusionPath,
      },
      checkpoint,
      consistencyPath,
    };
  }

  async _prepareAudit(tenantId, eventType, subject = null) {
    if (typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
        typeof eventType !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(eventType)) {
      throw new Error('AUDIT_EVENT_INVALID');
    }
    const receiptId = crypto.randomUUID();
    const createdAt = nowSeconds();
    const canonical = json([1, tenantId, receiptId, eventType, subject, createdAt]);
    const eventDigest = await digest(canonical);
    const signed = await this._signAuditPayload({
      version: 1, tenantId, receiptId, digest: eventDigest, issuedAt: createdAt,
    });
    return {
      receiptId, eventType, subjectHash: typeof subject === 'string' ? await digest(subject) : null,
      eventDigest, createdAt,
      keyId: signed.keyId, proofSignature: signed.signature, proofIssuedAt: createdAt,
    };
  }

  _commitAudit(prepared) {
    const result = this.ctx.storage.sql.exec(
      'INSERT INTO audit_events(receipt_id,event_type,subject,digest,created_at,key_id,proof_signature,proof_issued_at) VALUES(?,?,?,?,?,?,?,?) RETURNING sequence',
      prepared.receiptId, prepared.eventType, prepared.subjectHash, prepared.eventDigest, prepared.createdAt,
      prepared.keyId, prepared.proofSignature, prepared.proofIssuedAt,
    ).one();
    return { receiptId: prepared.receiptId, integrityProof: prepared.proofSignature,
      createdAt: prepared.createdAt, sequence: result.sequence };
  }

  async _executeOperation(operation, input) {
    if (!OPERATIONS.has(operation) || !validObject(input) ||
        typeof input.tenantId !== 'string' || !TENANT.test(input.tenantId)) {
      throw new Error('AUTHORITY_REQUEST_INVALID');
    }
    const bound = this.ctx.storage.sql.exec('SELECT tenant_id FROM tenant_metadata LIMIT 1').toArray()[0];
    if (bound && bound.tenant_id !== input.tenantId) throw new Error('TENANT_ISOLATION_VIOLATION');
    if (!bound) this.ctx.storage.sql.exec('INSERT INTO tenant_metadata(tenant_id) VALUES(?)', input.tenantId);
    switch (operation) {
      case 'createOrRecoverDiiIdentity': {
        assertNoMasAuthenticationMaterial(input);
        if (!onlyKeys(input, ['tenantId','identityId','idempotencyKey','profile']) ||
            !validOpaqueRef(input.identityId) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256 || !validIdentityProfile(input.profile)) {
          throw new Error('DII_IDENTITY_CREATE_INVALID');
        }
        const requestDigest = await digest(json([input.tenantId, input.identityId, input.profile]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached.requestDigest === requestDigest
          ? cached.result
          : { status: 'conflict', identityId: input.identityId };
        const existing = this._get('dii-identity', input.identityId);
        if (existing) {
          if (existing.requestDigest !== requestDigest) return { status: 'conflict', identityId: input.identityId };
          const result = { status: 'already_processed', identityId: existing.identityId,
            subjectRef: existing.subjectRef, statusVersion: existing.statusVersion,
            profileVersion: existing.profileVersion ?? 1 };
          this._remember(operation, input.idempotencyKey, { requestDigest, result });
          return result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.created', input.identityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            result = retry.requestDigest === requestDigest ? retry.result
              : { status: 'conflict', identityId: input.identityId };
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (latest) {
            result = latest.requestDigest === requestDigest
              ? { status: 'already_processed', identityId: latest.identityId,
                  subjectRef: latest.subjectRef, statusVersion: latest.statusVersion,
                  profileVersion: latest.profileVersion ?? 1 }
              : { status: 'conflict', identityId: input.identityId };
            return;
          }
          const subjectRef = 'dii_sub_' + randomToken(24);
          const receipt = this._commitAudit(preparedAudit);
          const record = { identityId: input.identityId, subjectRef, profile: input.profile,
            status: 'active', statusVersion: 1, profileVersion: 1, proofingVersion: 0,
            requestDigest, createdAt: nowSeconds(), updatedAt: nowSeconds(), auditReceipt: receipt };
          this._put('dii-identity', input.identityId, record);
          result = { status: 'created', identityId: input.identityId, subjectRef,
            statusVersion: 1, profileVersion: 1, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, { requestDigest, result });
        });
        return result;
      }

      case 'getDiiIdentity': {
        if (!onlyKeys(input, ['tenantId','identityId']) || !validOpaqueRef(input.identityId)) {
          throw new Error('DII_IDENTITY_LOOKUP_INVALID');
        }
        const identity = this._get('dii-identity', input.identityId);
        if (!identity || identity.status === 'deleted') return { status: 'not_found' };
        const proofing = this._get('dii-proofing', input.identityId);
        return {
          status: identity.status, identityId: identity.identityId, subjectRef: identity.subjectRef,
          profile: identity.profile, profileVersion: identity.profileVersion ?? 1, statusVersion: identity.statusVersion,
          proofingVersion: identity.proofingVersion,
          ...(proofing ? { proofingDecision: proofing } : {}),
          createdAt: identity.createdAt, updatedAt: identity.updatedAt,
        };
      }

      case 'updateDiiIdentityProfile': {
        if (!onlyKeys(input, ['tenantId','identityId','expectedProfileVersion','profile','idempotencyKey']) ||
            !validOpaqueRef(input.identityId) ||
            !Number.isSafeInteger(input.expectedProfileVersion) || input.expectedProfileVersion < 1 ||
            !validIdentityProfile(input.profile) ||
            Object.keys(input.profile).some(key => key !== 'displayName') ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_IDENTITY_PROFILE_UPDATE_INVALID');
        const commandDigest = await digest(json([input.tenantId, input.identityId,
          input.expectedProfileVersion, input.profile]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const current = this._get('dii-identity', input.identityId);
        if (!current || current.status === 'deleted' ||
            (current.profileVersion ?? 1) !== input.expectedProfileVersion) {
          throw new Error('DII_IDENTITY_PROFILE_VERSION_CONFLICT');
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.profile-updated', input.identityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result;
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (!latest || latest.status === 'deleted' ||
              (latest.profileVersion ?? 1) !== input.expectedProfileVersion) {
            throw new Error('DII_IDENTITY_PROFILE_VERSION_CONFLICT');
          }
          latest.profile = { ...latest.profile, displayName: input.profile.displayName };
          latest.profileVersion = (latest.profileVersion ?? 1) + 1;
          latest.updatedAt = nowSeconds();
          const receipt = this._commitAudit(preparedAudit);
          this._put('dii-identity', input.identityId, latest);
          result = { updated: true, identityId: input.identityId, profile: latest.profile,
            profileVersion: latest.profileVersion, updatedAt: latest.updatedAt, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'createDiiApplicationMetadata': {
        const app = input.application;
        if (!onlyKeys(input, ['tenantId','application','idempotencyKey']) ||
            !onlyKeys(app, ['applicationId','organisationId','ownerIdentityId','name','type','redirectUris','scopes']) ||
            typeof app.applicationId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(app.applicationId) ||
            typeof app.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(app.organisationId) ||
            !validOpaqueRef(app.ownerIdentityId) ||
            typeof app.name !== 'string' || app.name.trim() !== app.name || app.name.length < 2 || app.name.length > 100 ||
            !['public','confidential'].includes(app.type) ||
            !Array.isArray(app.redirectUris) || app.redirectUris.length < 1 || app.redirectUris.length > 20 ||
            app.redirectUris.some(value => {
              if (typeof value !== 'string' || value.length > 2048) return true;
              try {
                const url = new URL(value);
                const local = ['localhost','127.0.0.1','[::1]'].includes(url.hostname);
                return ((!local && url.protocol !== 'https:') || (local && !['http:','https:'].includes(url.protocol)) ||
                  url.username || url.password || url.hash || url.href !== value);
              } catch { return true; }
            }) || new Set(app.redirectUris).size !== app.redirectUris.length ||
            !Array.isArray(app.scopes) || app.scopes.length > ALL_PERMISSIONS.length + 3 ||
            new Set(app.scopes).size !== app.scopes.length ||
            app.scopes.some(scope => !ALL_PERMISSIONS.includes(scope) && !['openid','profile','email'].includes(scope)) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_APPLICATION_METADATA_INVALID');
        const organisation = this._get('dii-organisation', app.organisationId);
        const owner = this._get('dii-identity', app.ownerIdentityId);
        if (!organisation || organisation.status !== 'active' ||
            !organisation.members?.some(member => member.identityId === app.ownerIdentityId &&
              member.status === 'active' && ['owner','admin'].includes(member.role)) ||
            !owner || owner.status !== 'active') throw new Error('DII_APPLICATION_OWNER_NOT_AUTHORIZED');
        const commandDigest = await digest(json([input.tenantId, app]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const existing = this._get('dii-application', app.applicationId);
        if (existing) throw new Error('DII_APPLICATION_EXISTS');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.application.created', app.applicationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          if (this._get('dii-application', app.applicationId)) throw new Error('DII_APPLICATION_EXISTS');
          const latestOrganisation = this._get('dii-organisation', app.organisationId);
          const latestOwner = this._get('dii-identity', app.ownerIdentityId);
          if (!latestOrganisation || latestOrganisation.status !== 'active' ||
              !latestOrganisation.members?.some(member => member.identityId === app.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role)) ||
              !latestOwner || latestOwner.status !== 'active') {
            throw new Error('DII_APPLICATION_OWNER_NOT_AUTHORIZED');
          }
          const now = nowSeconds();
          const record = { ...app, status:'active', version:1, tokenVersion:1,
            createdAt:now, updatedAt:now };
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-application', app.applicationId, record);
          result = { created:true, application:record, auditReceipt };
          this._remember(operation, input.idempotencyKey, { requestDigest:commandDigest, result });
        });
        return result;
      }

      case 'getDiiApplicationMetadata': {
        if (!onlyKeys(input, ['tenantId','applicationId']) ||
            typeof input.applicationId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.applicationId)) {
          throw new Error('DII_APPLICATION_LOOKUP_INVALID');
        }
        const application = this._get('dii-application', input.applicationId);
        return application ? { status:'found', application } : { status:'not_found' };
      }

      case 'listDiiApplicationMetadataForOrganisation': {
        if (!onlyKeys(input, ['tenantId','organisationId']) ||
            typeof input.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(input.organisationId)) {
          throw new Error('DII_APPLICATION_LIST_INVALID');
        }
        const rows = this.ctx.storage.sql.exec(
          'SELECT value_json FROM state_records WHERE kind = ? ORDER BY record_key', 'dii-application',
        ).toArray();
        return { applications: rows.map(row => parse(row.value_json))
          .filter(value => value?.organisationId === input.organisationId) };
      }

      case 'updateDiiApplicationMetadata': {
        const allowed = ['tenantId','applicationId','ownerIdentityId','expectedVersion','patch','idempotencyKey'];
        const patchKeys = ['name','redirectUris','scopes'];
        const patch = input.patch;
        if (!onlyKeys(input, allowed) || !onlyKeys(patch, patchKeys) || Object.keys(patch).length === 0 ||
            typeof input.applicationId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.applicationId) ||
            !validOpaqueRef(input.ownerIdentityId) || !Number.isSafeInteger(input.expectedVersion) ||
            input.expectedVersion < 1 || typeof input.idempotencyKey !== 'string' ||
            input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256 ||
            (patch.name !== undefined && (typeof patch.name !== 'string' || patch.name.trim() !== patch.name ||
              patch.name.length < 2 || patch.name.length > 100)) ||
            (patch.redirectUris !== undefined && (!Array.isArray(patch.redirectUris) ||
              patch.redirectUris.length < 1 || patch.redirectUris.length > 20 ||
              patch.redirectUris.some(value => {
                if (typeof value !== 'string' || value.length > 2048) return true;
                try {
                  const url = new URL(value), local = ['localhost','127.0.0.1','[::1]'].includes(url.hostname);
                  return ((!local && url.protocol !== 'https:') || (local && !['http:','https:'].includes(url.protocol)) ||
                    url.username || url.password || url.hash || url.href !== value);
                } catch { return true; }
              }) || new Set(patch.redirectUris).size !== patch.redirectUris.length)) ||
            (patch.scopes !== undefined && (!Array.isArray(patch.scopes) ||
              patch.scopes.length > ALL_PERMISSIONS.length + 3 || new Set(patch.scopes).size !== patch.scopes.length ||
              patch.scopes.some(scope => !ALL_PERMISSIONS.includes(scope) && !['openid','profile','email'].includes(scope))))) {
          throw new Error('DII_APPLICATION_UPDATE_INVALID');
        }
        const current = this._get('dii-application', input.applicationId);
        if (!current || current.ownerIdentityId !== input.ownerIdentityId || current.status !== 'active' ||
            current.version !== input.expectedVersion) throw new Error('DII_APPLICATION_VERSION_CONFLICT');
        const commandDigest = await digest(json([input.tenantId,input.applicationId,input.ownerIdentityId,
          input.expectedVersion,patch]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.application.updated', input.applicationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latest = this._get('dii-application',input.applicationId);
          if (!latest || latest.ownerIdentityId !== input.ownerIdentityId ||
              latest.status !== 'active' || latest.version !== input.expectedVersion) {
            throw new Error('DII_APPLICATION_VERSION_CONFLICT');
          }
          const organisation = this._get('dii-organisation', latest.organisationId);
          const owner = this._get('dii-identity', input.ownerIdentityId);
          if (!organisation || organisation.status !== 'active' || !owner || owner.status !== 'active' ||
              !organisation.members?.some(member => member.identityId === input.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_APPLICATION_OWNER_NOT_AUTHORIZED');
          }
          Object.assign(latest,patch);
          latest.version += 1; latest.tokenVersion += 1; latest.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-application',input.applicationId,latest);
          result = { updated:true,application:latest,auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'revokeDiiApplicationMetadata': {
        if (!onlyKeys(input,['tenantId','applicationId','ownerIdentityId','expectedVersion','idempotencyKey']) ||
            typeof input.applicationId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.applicationId) ||
            !validOpaqueRef(input.ownerIdentityId) || !Number.isSafeInteger(input.expectedVersion) ||
            input.expectedVersion < 1 || typeof input.idempotencyKey !== 'string' ||
            input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256) {
          throw new Error('DII_APPLICATION_REVOKE_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId,input.applicationId,input.ownerIdentityId,input.expectedVersion]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.application.revoked',input.applicationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latest = this._get('dii-application',input.applicationId);
          if (!latest || latest.ownerIdentityId !== input.ownerIdentityId ||
              latest.status !== 'active' || latest.version !== input.expectedVersion) {
            throw new Error('DII_APPLICATION_VERSION_CONFLICT');
          }
          const organisation = this._get('dii-organisation', latest.organisationId);
          const owner = this._get('dii-identity', input.ownerIdentityId);
          if (!organisation || organisation.status !== 'active' || !owner || owner.status !== 'active' ||
              !organisation.members?.some(member => member.identityId === input.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_APPLICATION_OWNER_NOT_AUTHORIZED');
          }
          latest.status = 'revoked'; latest.version += 1; latest.tokenVersion += 1;
          latest.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-application',input.applicationId,latest);
          result = { revoked:true,version:latest.version,tokenVersion:latest.tokenVersion,auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'createDiiServiceIdentityMetadata': {
        const service = input.serviceIdentity;
        if (!onlyKeys(input, ['tenantId','serviceIdentity','idempotencyKey']) ||
            !onlyKeys(service, ['serviceIdentityId','organisationId','ownerIdentityId','name','description']) ||
            typeof service.serviceIdentityId !== 'string' || !/^mdi_svc_[a-f0-9]{32}$/.test(service.serviceIdentityId) ||
            typeof service.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(service.organisationId) ||
            !validOpaqueRef(service.ownerIdentityId) || typeof service.name !== 'string' ||
            service.name.trim() !== service.name || service.name.length < 2 || service.name.length > 100 ||
            typeof service.description !== 'string' || service.description.length > 500 ||
            /[\u0000-\u001f\u007f]/.test(service.name + service.description) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_SERVICE_IDENTITY_METADATA_INVALID');
        const org = this._get('dii-organisation', service.organisationId);
        const owner = this._get('dii-identity', service.ownerIdentityId);
        const authorized = value => value?.status === 'active' &&
          value.members?.some(member => member.identityId === service.ownerIdentityId &&
            member.status === 'active' && ['owner','admin'].includes(member.role));
        if (!authorized(org) || owner?.status !== 'active') throw new Error('DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED');
        const commandDigest = await digest(json([input.tenantId, service]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        if (this._get('dii-service-identity', service.serviceIdentityId)) throw new Error('DII_SERVICE_IDENTITY_EXISTS');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.service-identity.created', service.serviceIdentityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latestOrg = this._get('dii-organisation', service.organisationId);
          const latestOwner = this._get('dii-identity', service.ownerIdentityId);
          if (!authorized(latestOrg) || latestOwner?.status !== 'active') throw new Error('DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED');
          if (this._get('dii-service-identity', service.serviceIdentityId)) throw new Error('DII_SERVICE_IDENTITY_EXISTS');
          const now = nowSeconds();
          const record = { ...service, subjectRef: service.serviceIdentityId, status: 'active', version: 1, createdAt: now, updatedAt: now };
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-service-identity', service.serviceIdentityId, record);
          result = { created: true, serviceIdentity: record, auditReceipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'getDiiServiceIdentityMetadata': {
        if (!onlyKeys(input, ['tenantId','serviceIdentityId']) ||
            typeof input.serviceIdentityId !== 'string' || !/^mdi_svc_[a-f0-9]{32}$/.test(input.serviceIdentityId)) {
          throw new Error('DII_SERVICE_IDENTITY_LOOKUP_INVALID');
        }
        const serviceIdentity = this._get('dii-service-identity', input.serviceIdentityId);
        return serviceIdentity ? { status: 'found', serviceIdentity } : { status: 'not_found' };
      }

      case 'bindDiiClientResource': {
        if (!onlyKeys(input, ['tenantId','authorityId','clientId','audience','resource','actorIdentityId','idempotencyKey']) ||
            typeof input.authorityId !== 'string' || input.authorityId.length < 1 || input.authorityId.length > 128 ||
            input.authorityId.trim() !== input.authorityId ||
            typeof input.clientId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.clientId) ||
            !validHttpsResourceUri(input.audience) || !validHttpsResourceUri(input.resource) ||
            !validOpaqueRef(input.actorIdentityId) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_CLIENT_RESOURCE_BINDING_INVALID');
        const bindingKey = await digest(json([input.tenantId,input.authorityId,input.clientId,input.audience,input.resource]));
        const commandDigest = await digest(json([input.tenantId,input.authorityId,input.clientId,input.audience,
          input.resource,input.actorIdentityId]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const app = this._get('dii-application',input.clientId);
        const org = app && this._get('dii-organisation',app.organisationId);
        const appOwner = app && this._get('dii-identity',app.ownerIdentityId);
        const actor = this._get('dii-identity',input.actorIdentityId);
        if (!app || app.status !== 'active' || !org || org.status !== 'active' ||
            !appOwner || appOwner.status !== 'active' ||
            !org.members?.some(member => member.identityId === app.ownerIdentityId && member.status === 'active') ||
            !actor || actor.status !== 'active' ||
            !org.members?.some(member => member.identityId === input.actorIdentityId &&
              member.status === 'active' && ['owner','admin'].includes(member.role))) {
          throw new Error('DII_CLIENT_RESOURCE_BINDING_OWNER_NOT_AUTHORIZED');
        }
        const existing = this._get('dii-client-resource-binding',bindingKey);
        if (existing) {
          if (existing.status !== 'active' || existing.organisationId !== app.organisationId) {
            throw new Error('DII_CLIENT_RESOURCE_BINDING_CONFLICT');
          }
          const result = { bound: true, binding: existing };
          this._remember(operation,input.idempotencyKey,{ requestDigest: commandDigest, result });
          return result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.client-resource.bound',bindingKey);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latestApp = this._get('dii-application',input.clientId);
          const latestOrg = latestApp && this._get('dii-organisation',latestApp.organisationId);
          const latestOwner = latestApp && this._get('dii-identity',latestApp.ownerIdentityId);
          const latestActor = this._get('dii-identity',input.actorIdentityId);
          if (!latestApp || latestApp.status !== 'active' || !latestOrg || latestOrg.status !== 'active' ||
              !latestOwner || latestOwner.status !== 'active' ||
              !latestOrg.members?.some(member => member.identityId === latestApp.ownerIdentityId && member.status === 'active') ||
              !latestActor || latestActor.status !== 'active' ||
              !latestOrg.members?.some(member => member.identityId === input.actorIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_CLIENT_RESOURCE_BINDING_OWNER_NOT_AUTHORIZED');
          }
          const raced = this._get('dii-client-resource-binding',bindingKey);
          if (raced) {
            if (raced.status !== 'active' || raced.organisationId !== latestApp.organisationId) {
              throw new Error('DII_CLIENT_RESOURCE_BINDING_CONFLICT');
            }
            result = { bound: true, binding: raced };
            this._remember(operation,input.idempotencyKey,{ requestDigest: commandDigest, result });
            return;
          }
          const now = nowSeconds();
          const binding = {
            id: 'mdi_masbinding_' + randomToken(16),
            tenantId: input.tenantId, authorityId: input.authorityId,
            clientId: input.clientId, organisationId: latestApp.organisationId,
            audience: input.audience, resource: input.resource,
            status: 'active', version: 1, boundByIdentityId: input.actorIdentityId,
            createdAt: now, updatedAt: now,
          };
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-client-resource-binding',bindingKey,binding);
          result = { bound: true, binding, auditReceipt };
          this._remember(operation,input.idempotencyKey,{ requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'resolveDiiClientResourceContext': {
        if (!onlyKeys(input, ['tenantId','authorityId','clientId','audience','resource']) ||
            typeof input.authorityId !== 'string' || input.authorityId.length < 1 || input.authorityId.length > 128 ||
            input.authorityId.trim() !== input.authorityId ||
            typeof input.clientId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.clientId) ||
            !validHttpsResourceUri(input.audience) || !validHttpsResourceUri(input.resource)) {
          throw new Error('DII_CLIENT_RESOURCE_LOOKUP_INVALID');
        }
        const bindingKey = await digest(json([input.tenantId,input.authorityId,input.clientId,input.audience,input.resource]));
        const binding = this._get('dii-client-resource-binding',bindingKey);
        if (!binding) return { status: 'not_found' };
        const app = this._get('dii-application',input.clientId);
        const org = app && this._get('dii-organisation',app.organisationId);
        const owner = app && this._get('dii-identity',app.ownerIdentityId);
        const ownerMembership = org?.members?.find(member =>
          member.identityId === app.ownerIdentityId && member.status === 'active');
        if (binding.status !== 'active' || !app || app.status !== 'active' ||
            app.applicationId !== input.clientId || !org || org.status !== 'active' ||
            !owner || owner.status !== 'active' || !ownerMembership ||
            binding.organisationId !== app.organisationId) return { status: 'disabled' };
        return {
          status: 'active', tenantId: input.tenantId, authorityId: input.authorityId,
          clientId: input.clientId, organisationId: binding.organisationId,
          audience: input.audience, resource: input.resource, version: binding.version,
        };
      }

      case 'revokeDiiClientResource': {
        if (!onlyKeys(input, ['tenantId','authorityId','clientId','audience','resource','actorIdentityId','expectedVersion','idempotencyKey']) ||
            typeof input.authorityId !== 'string' || input.authorityId.length < 1 || input.authorityId.length > 128 ||
            input.authorityId.trim() !== input.authorityId ||
            typeof input.clientId !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(input.clientId) ||
            !validHttpsResourceUri(input.audience) || !validHttpsResourceUri(input.resource) ||
            !validOpaqueRef(input.actorIdentityId) || !Number.isSafeInteger(input.expectedVersion) ||
            input.expectedVersion < 1 || typeof input.idempotencyKey !== 'string' ||
            input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256) {
          throw new Error('DII_CLIENT_RESOURCE_REVOKE_INVALID');
        }
        const bindingKey = await digest(json([input.tenantId,input.authorityId,input.clientId,input.audience,input.resource]));
        const commandDigest = await digest(json([input.tenantId,input.authorityId,input.clientId,input.audience,
          input.resource,input.actorIdentityId,input.expectedVersion]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.client-resource.revoked',bindingKey);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const binding = this._get('dii-client-resource-binding',bindingKey);
          const app = this._get('dii-application',input.clientId);
          const org = app && this._get('dii-organisation',app.organisationId);
          const actor = this._get('dii-identity',input.actorIdentityId);
          if (!binding || binding.status !== 'active' || binding.version !== input.expectedVersion) {
            throw new Error('DII_CLIENT_RESOURCE_VERSION_CONFLICT');
          }
          if (!app || app.status !== 'active' || !org || org.status !== 'active' ||
              !actor || actor.status !== 'active' ||
              !org.members?.some(member => member.identityId === input.actorIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_CLIENT_RESOURCE_BINDING_OWNER_NOT_AUTHORIZED');
          }
          binding.status = 'revoked'; binding.version += 1; binding.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-client-resource-binding',bindingKey,binding);
          result = { revoked: true, version: binding.version, auditReceipt };
          this._remember(operation,input.idempotencyKey,{ requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'consumeDiiAuthorizationReplay': {
        if (!onlyKeys(input, ['tenantId','keyId','correlationId','signatureCreated','signatureExpires','requestBodySha256']) ||
            typeof input.keyId !== 'string' || input.keyId.length < 1 || input.keyId.length > 256 ||
            input.keyId.trim() !== input.keyId ||
            typeof input.correlationId !== 'string' || input.correlationId.length < 16 || input.correlationId.length > 256 ||
            input.correlationId.trim() !== input.correlationId ||
            !Number.isSafeInteger(input.signatureCreated) || input.signatureCreated < 0 ||
            !Number.isSafeInteger(input.signatureExpires) || input.signatureExpires <= input.signatureCreated ||
            typeof input.requestBodySha256 !== 'string' || !/^[a-f0-9]{64}$/.test(input.requestBodySha256)) {
          throw new Error('DII_AUTHORIZATION_REPLAY_INPUT_INVALID');
        }
        if (input.signatureExpires <= nowSeconds()) return { consumed: false, reason: 'expired' };
        const replayKey = await digest(json([input.tenantId,input.keyId,input.correlationId]));
        let consumed = false;
        this.ctx.storage.transactionSync(() => {
          const existing = this._get('dii-mas-request-replay',replayKey);
          if (existing) { consumed = false; return; }
          const record = {
            tenantId: input.tenantId, keyId: input.keyId, correlationId: input.correlationId,
            signatureCreated: input.signatureCreated, signatureExpires: input.signatureExpires,
            requestBodySha256: input.requestBodySha256, consumedAt: nowSeconds(),
          };
          this._put('dii-mas-request-replay',replayKey,record,input.signatureExpires);
          consumed = true;
        });
        return { consumed, reason: consumed ? 'consumed' : 'replay' };
      }

      case 'pruneDiiAuthorizationReplay': {
        if (!onlyKeys(input, ['tenantId','safeBefore']) ||
            !Number.isSafeInteger(input.safeBefore) || input.safeBefore < 0 || input.safeBefore > nowSeconds()) {
          throw new Error('DII_AUTHORIZATION_REPLAY_PRUNE_INVALID');
        }
        const rows = this.ctx.storage.sql.exec(
          'SELECT record_key FROM state_records WHERE kind = ? AND expires_at IS NOT NULL AND expires_at < ?',
          'dii-mas-request-replay', input.safeBefore,
        ).toArray();
        for (const row of rows) this._delete('dii-mas-request-replay',row.record_key);
        return { pruned: rows.length };
      }

      case 'resolveDiiSubjectReference': {
        if (!onlyKeys(input, ['tenantId','subjectRef']) ||
            typeof input.subjectRef !== 'string' || input.subjectRef.length < 16 || input.subjectRef.length > 256) {
          throw new Error('DII_SUBJECT_REFERENCE_LOOKUP_INVALID');
        }
        if (/^mdi_svc_[a-f0-9]{32}$/.test(input.subjectRef)) {
          const service = this._get('dii-service-identity', input.subjectRef);
          if (!service) return { status: 'not_found' };
          const organisation = this._get('dii-organisation', service.organisationId);
          if (service.serviceIdentityId !== input.subjectRef || service.status !== 'active' || organisation?.status !== 'active') {
            return { status: 'disabled' };
          }
          return { status: 'active', tenantId: input.tenantId, principalType: 'service',
            subjectRef: input.subjectRef, serviceIdentityId: service.serviceIdentityId,
            organisationId: service.organisationId };
        }
        if (!/^dii_sub_[A-Za-z0-9_-]{32,128}$/.test(input.subjectRef)) {
          return { status: 'not_found' };
        }
        const matches = this.ctx.storage.sql.exec(
          "SELECT record_key, value_json FROM state_records WHERE kind = ? AND json_extract(value_json, '$.subjectRef') = ? ORDER BY record_key LIMIT 2",
          'dii-identity', input.subjectRef,
        ).toArray();
        if (matches.length > 1) return { status: 'ambiguous' };
        if (matches.length === 0) return { status: 'not_found' };
        const identity = parse(matches[0].value_json);
        if (!identity || identity.identityId !== matches[0].record_key || identity.status !== 'active' || identity.subjectRef !== input.subjectRef) {
          return { status: 'disabled' };
        }
        return { status: 'active', tenantId: input.tenantId, principalType: 'person',
          subjectRef: input.subjectRef, identityId: identity.identityId };
      }

      case 'listDiiServiceIdentityMetadataForOrganisation': {
        if (!onlyKeys(input, ['tenantId','organisationId']) ||
            typeof input.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(input.organisationId)) {
          throw new Error('DII_SERVICE_IDENTITY_LIST_INVALID');
        }
        const rows = this.ctx.storage.sql.exec(
          'SELECT value_json FROM state_records WHERE kind = ? ORDER BY record_key', 'dii-service-identity',
        ).toArray();
        return { serviceIdentities: rows.map(row => parse(row.value_json))
          .filter(value => value?.organisationId === input.organisationId) };
      }

      case 'updateDiiServiceIdentityMetadata': {
        const patch = input.patch;
        if (!onlyKeys(input, ['tenantId','serviceIdentityId','ownerIdentityId','expectedVersion','patch','idempotencyKey']) ||
            !onlyKeys(patch, ['name','description']) || Object.keys(patch).length === 0 ||
            typeof input.serviceIdentityId !== 'string' || !/^mdi_svc_[a-f0-9]{32}$/.test(input.serviceIdentityId) ||
            !validOpaqueRef(input.ownerIdentityId) || !Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256 ||
            (patch.name !== undefined && (typeof patch.name !== 'string' || patch.name.trim() !== patch.name ||
              patch.name.length < 2 || patch.name.length > 100)) ||
            (patch.description !== undefined && (typeof patch.description !== 'string' || patch.description.length > 500)) ||
            /[\u0000-\u001f\u007f]/.test([patch.name, patch.description].filter(Boolean).join(''))) {
          throw new Error('DII_SERVICE_IDENTITY_UPDATE_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId,input.serviceIdentityId,input.ownerIdentityId,input.expectedVersion,patch]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.service-identity.updated', input.serviceIdentityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latest = this._get('dii-service-identity', input.serviceIdentityId);
          const org = latest && this._get('dii-organisation', latest.organisationId);
          const owner = this._get('dii-identity', input.ownerIdentityId);
          if (!latest || latest.ownerIdentityId !== input.ownerIdentityId || latest.status !== 'active' ||
              latest.version !== input.expectedVersion) throw new Error('DII_SERVICE_IDENTITY_VERSION_CONFLICT');
          if (!org || org.status !== 'active' || owner?.status !== 'active' ||
              !org.members?.some(member => member.identityId === input.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED');
          }
          Object.assign(latest, patch);
          latest.version += 1; latest.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-service-identity', input.serviceIdentityId, latest);
          result = { updated: true, serviceIdentity: latest, auditReceipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'revokeDiiServiceIdentityMetadata': {
        if (!onlyKeys(input, ['tenantId','serviceIdentityId','ownerIdentityId','expectedVersion','idempotencyKey']) ||
            typeof input.serviceIdentityId !== 'string' || !/^mdi_svc_[a-f0-9]{32}$/.test(input.serviceIdentityId) ||
            !validOpaqueRef(input.ownerIdentityId) || !Number.isSafeInteger(input.expectedVersion) ||
            input.expectedVersion < 1 || typeof input.idempotencyKey !== 'string' ||
            input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256) {
          throw new Error('DII_SERVICE_IDENTITY_REVOKE_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId,input.serviceIdentityId,input.ownerIdentityId,input.expectedVersion]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.service-identity.revoked', input.serviceIdentityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const latest = this._get('dii-service-identity', input.serviceIdentityId);
          const org = latest && this._get('dii-organisation', latest.organisationId);
          const owner = this._get('dii-identity', input.ownerIdentityId);
          if (!latest || latest.ownerIdentityId !== input.ownerIdentityId || latest.status !== 'active' ||
              latest.version !== input.expectedVersion) throw new Error('DII_SERVICE_IDENTITY_VERSION_CONFLICT');
          if (!org || org.status !== 'active' || owner?.status !== 'active' ||
              !org.members?.some(member => member.identityId === input.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_SERVICE_IDENTITY_OWNER_NOT_AUTHORIZED');
          }
          latest.status = 'revoked'; latest.version += 1; latest.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-service-identity', input.serviceIdentityId, latest);
          result = { revoked: true, version: latest.version, auditReceipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'getDiiAuthorizationPolicy': {
        if (!onlyKeys(input, ['tenantId','organisationId']) ||
            typeof input.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(input.organisationId)) {
          throw new Error('DII_AUTHORIZATION_POLICY_LOOKUP_INVALID');
        }
        const policy = this._get('dii-authorization-policy', input.organisationId);
        return policy ? { status: 'found', policy } : { status: 'not_found' };
      }

      case 'updateDiiAuthorizationPolicy': {
        const rules = input.rules;
        if (!onlyKeys(input, ['tenantId','organisationId','ownerIdentityId','expectedVersion','rules','idempotencyKey']) ||
            typeof input.organisationId !== 'string' || !/^mdi_org_[a-f0-9]{32}$/.test(input.organisationId) ||
            !validOpaqueRef(input.ownerIdentityId) || !Number.isSafeInteger(input.expectedVersion) ||
            input.expectedVersion < 0 || !Array.isArray(rules) || rules.length > 256 ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256 ||
            rules.some(rule => !onlyKeys(rule, ['subjectType','subjectId','permission','effect']) ||
              !['identity','service'].includes(rule.subjectType) ||
              typeof rule.subjectId !== 'string' ||
              (rule.subjectType === 'identity' && !validOpaqueRef(rule.subjectId)) ||
              (rule.subjectType === 'service' && !/^mdi_svc_[a-f0-9]{32}$/.test(rule.subjectId)) ||
              typeof rule.permission !== 'string' || !ALL_PERMISSIONS.includes(rule.permission) ||
              !['allow','deny'].includes(rule.effect)) ||
            new Set(rules.map(rule => [rule.subjectType,rule.subjectId,rule.permission].join(':'))).size !== rules.length) {
          throw new Error('DII_AUTHORIZATION_POLICY_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId,input.organisationId,input.ownerIdentityId,
          input.expectedVersion,rules]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.authorization-policy.updated', input.organisationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const org = this._get('dii-organisation',input.organisationId);
          const owner = this._get('dii-identity',input.ownerIdentityId);
          if (!org || org.status !== 'active' || owner?.status !== 'active' ||
              !org.members?.some(member => member.identityId === input.ownerIdentityId &&
                member.status === 'active' && ['owner','admin'].includes(member.role))) {
            throw new Error('DII_AUTHORIZATION_POLICY_OWNER_NOT_AUTHORIZED');
          }
          for (const rule of rules) {
            if (rule.subjectType === 'identity') {
              const identity = this._get('dii-identity',rule.subjectId);
              if (!identity || identity.status !== 'active' ||
                  !org.members?.some(member => member.identityId === rule.subjectId && member.status === 'active')) {
                throw new Error('DII_AUTHORIZATION_POLICY_SUBJECT_INVALID');
              }
            } else {
              const service = this._get('dii-service-identity',rule.subjectId);
              if (!service || service.organisationId !== input.organisationId || service.status !== 'active') {
                throw new Error('DII_AUTHORIZATION_POLICY_SUBJECT_INVALID');
              }
            }
          }
          const current = this._get('dii-authorization-policy',input.organisationId);
          if ((current?.version ?? 0) !== input.expectedVersion) throw new Error('DII_AUTHORIZATION_POLICY_VERSION_CONFLICT');
          const policy = { organisationId: input.organisationId, version: input.expectedVersion + 1,
            rules: structuredClone(rules), updatedAt: nowSeconds() };
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-authorization-policy',input.organisationId,policy);
          result = { updated: true, policy, auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'createDiiOrganisation': {
        if (!onlyKeys(input, ['tenantId','organisationId','ownerIdentityId','name','idempotencyKey'])) {
          throw new Error('DII_ORGANISATION_CREATE_INVALID_KEYS');
        }
        if (!validOpaqueRef(input.organisationId)) throw new Error('DII_ORGANISATION_CREATE_INVALID_ORGANISATION_REFERENCE');
        if (!validOpaqueRef(input.ownerIdentityId)) throw new Error('DII_ORGANISATION_CREATE_INVALID_OWNER_REFERENCE');
        if (typeof input.name !== 'string' || input.name.trim().length < 2 ||
            input.name.trim().length > 120 || /[\u0000-\u001f\u007f]/.test(input.name)) {
          throw new Error('DII_ORGANISATION_CREATE_INVALID_NAME');
        }
        if (typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) {
          throw new Error('DII_ORGANISATION_CREATE_INVALID_IDEMPOTENCY'); 
        }
        const commandDigest = await digest(json([input.tenantId,input.organisationId,input.ownerIdentityId,input.name.trim()]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const owner = this._get('dii-identity',input.ownerIdentityId);
        if (!owner || owner.status !== 'active') throw new Error('DII_ORGANISATION_OWNER_NOT_FOUND');
        if (this._get('dii-organisation',input.organisationId)) throw new Error('DII_ORGANISATION_EXISTS');
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.organisation.created',input.organisationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          if (this._get('dii-organisation',input.organisationId)) throw new Error('DII_ORGANISATION_EXISTS');
          const now = nowSeconds();
          const record = { organisationId:input.organisationId,name:input.name.trim(),status:'active',
            createdAt:now,updatedAt:now,version:1,
            members:[{identityId:input.ownerIdentityId,role:'owner',status:'active',joinedAt:now}] };
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-organisation',input.organisationId,record);
          result = { created:true,organisation:{...record,members:undefined},auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'getDiiOrganisation': {
        if (!onlyKeys(input,['tenantId','organisationId']) || !validOpaqueRef(input.organisationId)) {
          throw new Error('DII_ORGANISATION_LOOKUP_INVALID');
        }
        const record = this._get('dii-organisation',input.organisationId);
        if (!record) return { status:'not_found' };
        const { members,...organisation } = record;
        return { status:'found',organisation };
      }

      case 'listDiiOrganisationsForIdentity': {
        if (!onlyKeys(input,['tenantId','identityId']) || !validOpaqueRef(input.identityId)) {
          throw new Error('DII_ORGANISATION_LIST_INVALID');
        }
        const rows = this.ctx.storage.sql.exec(
          "SELECT record_key,value_json FROM state_records WHERE kind = 'dii-organisation' ORDER BY record_key",
        ).toArray();
        const organisations = [];
        for (const row of rows) {
          const record = parse(row.value_json);
          if (record?.status === 'active' && record.members?.some(member =>
            member.identityId === input.identityId && member.status === 'active')) {
            const { members,...organisation } = record;
            organisations.push(organisation);
          }
        }
        return { organisations };
      }

      case 'getDiiOrganisationMembers': {
        if (!onlyKeys(input,['tenantId','organisationId']) || !validOpaqueRef(input.organisationId)) {
          throw new Error('DII_ORGANISATION_MEMBERS_INVALID');
        }
        const record = this._get('dii-organisation',input.organisationId);
        return record ? { members:record.members.filter(member => member.status === 'active').map(member => ({...member})) } : { status:'not_found' };
      }

      case 'addDiiOrganisationMember': {
        if (!onlyKeys(input,['tenantId','organisationId','identityId','role','idempotencyKey']) ||
            !validOpaqueRef(input.organisationId) || !validOpaqueRef(input.identityId) ||
            !['admin','developer','member'].includes(input.role) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_ORGANISATION_MEMBER_INVALID');
        const commandDigest = await digest(json([input.tenantId,input.organisationId,input.identityId,input.role]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const identity = this._get('dii-identity',input.identityId);
        if (!identity || identity.status !== 'active') throw new Error('DII_ORGANISATION_MEMBER_NOT_FOUND');
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.organisation.member-added',input.organisationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const record = this._get('dii-organisation',input.organisationId);
          if (!record || record.status !== 'active') throw new Error('DII_ORGANISATION_NOT_FOUND');
          if (record.members.some(member => member.identityId === input.identityId)) throw new Error('DII_ORGANISATION_MEMBER_EXISTS');
          const now = nowSeconds();
          const member = {identityId:input.identityId,role:input.role,status:'active',joinedAt:now};
          record.members.push(member); record.updatedAt = now; record.version += 1;
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-organisation',input.organisationId,record);
          result = { added:true,member,auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'updateDiiOrganisationMemberRole': {
        if (!onlyKeys(input,['tenantId','organisationId','identityId','role','expectedVersion','idempotencyKey']) ||
            !validOpaqueRef(input.organisationId) || !validOpaqueRef(input.identityId) ||
            !['admin','developer','member'].includes(input.role) ||
            !Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_ORGANISATION_ROLE_INVALID');
        const commandDigest = await digest(json([input.tenantId,input.organisationId,input.identityId,input.role,input.expectedVersion]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.organisation.member-role-updated',input.organisationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const record = this._get('dii-organisation',input.organisationId);
          if (!record || record.version !== input.expectedVersion) throw new Error('DII_ORGANISATION_VERSION_CONFLICT');
          const member = record.members.find(value => value.identityId === input.identityId && value.status === 'active');
          if (!member) throw new Error('DII_ORGANISATION_MEMBER_NOT_FOUND');
          if (member.role === 'owner') throw new Error('DII_ORGANISATION_OWNER_PROTECTED');
          member.role = input.role; record.version += 1; record.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-organisation',input.organisationId,record);
          result = { updated:true,member:{...member},version:record.version,auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'removeDiiOrganisationMember': {
        if (!onlyKeys(input,['tenantId','organisationId','identityId','expectedVersion','idempotencyKey']) ||
            !validOpaqueRef(input.organisationId) || !validOpaqueRef(input.identityId) ||
            !Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_ORGANISATION_MEMBER_REMOVE_INVALID');
        const commandDigest = await digest(json([input.tenantId,input.organisationId,input.identityId,input.expectedVersion]));
        const cached = this._idempotent(operation,input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const preparedAudit = await this._prepareAudit(input.tenantId,'dii.organisation.member-removed',input.organisationId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation,input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result; return;
          }
          const record = this._get('dii-organisation',input.organisationId);
          if (!record || record.version !== input.expectedVersion) throw new Error('DII_ORGANISATION_VERSION_CONFLICT');
          const member = record.members.find(value => value.identityId === input.identityId && value.status === 'active');
          if (!member) throw new Error('DII_ORGANISATION_MEMBER_NOT_FOUND');
          if (member.role === 'owner') throw new Error('DII_ORGANISATION_OWNER_PROTECTED');
          member.status = 'removed'; record.version += 1; record.updatedAt = nowSeconds();
          const auditReceipt = this._commitAudit(preparedAudit);
          this._put('dii-organisation',input.organisationId,record);
          result = { removed:true,version:record.version,auditReceipt };
          this._remember(operation,input.idempotencyKey,{requestDigest:commandDigest,result});
        });
        return result;
      }

      case 'bindDiiProofingDecision': {
        assertNoMasAuthenticationMaterial(input);
        if (!onlyKeys(input, ['tenantId','identityId','expectedStatusVersion','expectedProofingVersion','decisionId',
              'evidenceRef','evidenceDigest','decision','issuer','assuranceLevel','decidedAt','idempotencyKey']) ||
            !validOpaqueRef(input.identityId) || !validOpaqueRef(input.decisionId) ||
            !validOpaqueRef(input.evidenceRef) || !/^[a-f0-9]{64}$/.test(input.evidenceDigest ?? '') ||
            !['approved','rejected','review'].includes(input.decision) ||
            typeof input.issuer !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(input.issuer) ||
            !['low','substantial','high'].includes(input.assuranceLevel) ||
            !Number.isSafeInteger(input.decidedAt) || input.decidedAt < 1 ||
            !Number.isSafeInteger(input.expectedStatusVersion) || input.expectedStatusVersion < 1 ||
            !Number.isSafeInteger(input.expectedProofingVersion) || input.expectedProofingVersion < 0 ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) {
          throw new Error('DII_PROOFING_DECISION_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId, input.identityId, input.expectedStatusVersion,
          input.expectedProofingVersion, input.decisionId, input.evidenceRef, input.evidenceDigest,
          input.decision, input.issuer, input.assuranceLevel, input.decidedAt]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const identity = this._get('dii-identity', input.identityId);
        if (!identity || identity.status !== 'active' ||
            identity.statusVersion !== input.expectedStatusVersion) throw new Error('DII_IDENTITY_VERSION_CONFLICT');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.proofing-bound', input.identityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result;
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (!latest || latest.status !== 'active' ||
              latest.statusVersion !== input.expectedStatusVersion) throw new Error('DII_IDENTITY_VERSION_CONFLICT');
          const prior = this._get('dii-proofing', input.identityId);
          if ((prior?.proofingVersion ?? 0) !== input.expectedProofingVersion) {
            throw new Error('DII_PROOFING_VERSION_CONFLICT');
          }
          const proofingVersion = (prior?.proofingVersion ?? 0) + 1;
          const decision = {
            decisionId: input.decisionId, evidenceRef: input.evidenceRef,
            evidenceDigest: input.evidenceDigest, decision: input.decision,
            issuer: input.issuer, assuranceLevel: input.assuranceLevel,
            decidedAt: input.decidedAt, proofingVersion,
          };
          const receipt = this._commitAudit(preparedAudit);
          this._put('dii-proofing', input.identityId, decision);
          latest.proofingVersion = proofingVersion;
          latest.updatedAt = nowSeconds();
          this._put('dii-identity', input.identityId, latest);
          result = { bound: true, identityId: input.identityId,
            proofingVersion, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'transitionDiiIdentityStatus': {
        if (!onlyKeys(input, ['tenantId','identityId','expectedStatusVersion','status','reasonCode','idempotencyKey']) ||
            !validOpaqueRef(input.identityId) ||
            !Number.isSafeInteger(input.expectedStatusVersion) || input.expectedStatusVersion < 1 ||
            !['active','suspended','deleted'].includes(input.status) ||
            typeof input.reasonCode !== 'string' || !/^[a-z][a-z0-9._:-]{0,95}$/.test(input.reasonCode) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_IDENTITY_TRANSITION_INVALID');
        const commandDigest = await digest(json([input.tenantId, input.identityId, input.expectedStatusVersion,
          input.status, input.reasonCode]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const current = this._get('dii-identity', input.identityId);
        if (!current || current.statusVersion !== input.expectedStatusVersion ||
            current.status === 'deleted' || current.status === input.status) {
          throw new Error('DII_IDENTITY_VERSION_CONFLICT');
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.status-changed', input.identityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result;
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (!latest || latest.statusVersion !== input.expectedStatusVersion ||
              latest.status === 'deleted' || latest.status === input.status) {
            throw new Error('DII_IDENTITY_VERSION_CONFLICT');
          }
          // Only identities with a complete, matching MAS registration may
          // enter the MAS revocation outbox. First-party DII identities without
          // a MAS principal still transition and audit locally, but must not
          // emit events that MAS cannot authenticate or bind to credentials.
          let masPrincipal = null;
          let masRegistration = null;
          if (latest.registrationKey) {
            masPrincipal = this._get('mas-identity-principal', input.identityId);
            masRegistration = this._get('mas-identity', latest.registrationKey);
            const matches = masPrincipal && masRegistration &&
              masPrincipal.tenantId === input.tenantId &&
              masPrincipal.clientId === latest.clientId &&
              masPrincipal.principalType === latest.principalType &&
              masPrincipal.principalRef === input.identityId &&
              masPrincipal.subjectRef === latest.subjectRef &&
              masPrincipal.registrationKey === latest.registrationKey &&
              masRegistration.tenantId === input.tenantId &&
              masRegistration.clientId === latest.clientId &&
              masRegistration.principalType === latest.principalType &&
              masRegistration.principalRef === input.identityId &&
              masRegistration.subjectRef === latest.subjectRef;
            if (!matches) throw new Error('DII_MAS_REGISTRATION_BINDING_INVALID');
          }
          latest.status = input.status;
          latest.statusVersion += 1;
          latest.updatedAt = nowSeconds();
          if (input.status === 'deleted') {
            latest.profile = {};
            this._delete('dii-proofing', input.identityId);
          }
          const receipt = this._commitAudit(preparedAudit);
          this._put('dii-identity', input.identityId, latest);
          let lifecycleEventId = null;
          if (masPrincipal && masRegistration) {
            masPrincipal.status = input.status === 'active' ? 'active' : 'disabled';
            this._put('mas-identity-principal', input.identityId, masPrincipal);
            masRegistration.status = input.status;
            this._put('mas-identity', latest.registrationKey, masRegistration);
            lifecycleEventId = 'dii_evt_' + randomToken(18);
            this._put('dii-lifecycle-outbox', lifecycleEventId, {
              eventId: lifecycleEventId, tenantId: input.tenantId, identityId: input.identityId,
              principalRef: input.identityId, clientId: latest.clientId,
              principalType: latest.principalType, subjectRef: latest.subjectRef,
              eventType: 'identity.status.changed', status: input.status,
              statusVersion: latest.statusVersion, reasonCode: input.reasonCode,
              createdAt: nowSeconds(), deliveryStatus: 'pending', attempts: 0,
              auditReceipt: receipt,
            });
          }
          result = { status: latest.status, statusVersion: latest.statusVersion,
            lifecycleEventId, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'claimDiiLifecycleOutbox': {
        if (!onlyKeys(input, ['tenantId','workerId','limit','leaseSeconds']) ||
            typeof input.workerId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(input.workerId) ||
            !Number.isInteger(input.limit) || input.limit < 1 || input.limit > 25 ||
            !Number.isInteger(input.leaseSeconds) || input.leaseSeconds < 10 || input.leaseSeconds > 300) {
          throw new Error('DII_LIFECYCLE_CLAIM_INVALID');
        }
        const claimed = [];
        this.ctx.storage.transactionSync(() => {
          const now = nowSeconds();
          // Filter eligibility in SQLite before LIMIT. Otherwise a leased
          // oldest row can occupy the page and starve every later pending event.
          const rows = this.ctx.storage.sql.exec(
            `SELECT record_key FROM state_records
             WHERE kind = ?
               AND COALESCE(json_extract(value_json, '$.deliveryStatus'), 'pending') <> 'delivered'
               AND (json_extract(value_json, '$.leaseUntil') IS NULL
                    OR CAST(json_extract(value_json, '$.leaseUntil') AS INTEGER) <= ?)
               AND (json_extract(value_json, '$.nextAttemptAt') IS NULL
                    OR CAST(json_extract(value_json, '$.nextAttemptAt') AS INTEGER) <= ?)
             ORDER BY record_key LIMIT ?`,
            'dii-lifecycle-outbox', now, now, input.limit,
          ).toArray();
          for (const row of rows) {
            const event = this._get('dii-lifecycle-outbox', row.record_key);
            if (!event || event.deliveryStatus === 'delivered' ||
                (event.leaseUntil && event.leaseUntil > now)) continue;
            event.leaseToken = randomToken(24);
            event.leaseOwner = input.workerId;
            event.leaseUntil = now + input.leaseSeconds;
            event.nextAttemptAt = null;
            event.attempts += 1;
            this._put('dii-lifecycle-outbox', row.record_key, event);
            claimed.push({ ...event });
          }
        });
        return { events: claimed };
      }

      case 'completeDiiLifecycleOutbox': {
        if (!onlyKeys(input, ['tenantId','eventId','workerId','leaseToken','outcome']) ||
            !validOpaqueRef(input.eventId) ||
            typeof input.workerId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(input.workerId) ||
            typeof input.leaseToken !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(input.leaseToken) ||
            !['delivered','retry'].includes(input.outcome)) throw new Error('DII_LIFECYCLE_COMPLETION_INVALID');
        let completed = false;
        this.ctx.storage.transactionSync(() => {
          const event = this._get('dii-lifecycle-outbox', input.eventId);
          if (!event || event.deliveryStatus === 'delivered' ||
              event.leaseOwner !== input.workerId || event.leaseToken !== input.leaseToken ||
              !event.leaseUntil || event.leaseUntil <= nowSeconds()) return;
          if (input.outcome === 'delivered') {
            // Once the downstream authority acknowledges the lifecycle event,
            // remove its subject reference rather than retaining it indefinitely.
            this._delete('dii-lifecycle-outbox', input.eventId);
          } else {
            event.deliveryStatus = 'pending';
            event.leaseOwner = null;
            event.leaseToken = null;
            event.leaseUntil = null;
            event.lastAttemptAt = nowSeconds();
            // Bounded exponential retry delay prevents a failed downstream
            // consumer from hot-looping the Durable Object and MAS endpoint.
            const retryDelaySeconds = Math.min(3600, 5 * (2 ** Math.min(Math.max(event.attempts - 1, 0), 10)));
            event.nextAttemptAt = event.lastAttemptAt + retryDelaySeconds;
            this._put('dii-lifecycle-outbox', input.eventId, event);
          }
          completed = true;
        });
        return { completed };
      }

      case 'appendDiiAuditReceipt': {
        if (!onlyKeys(input, ['tenantId','eventType','subjectRef','metadata','idempotencyKey']) ||
            typeof input.eventType !== 'string' || !/^dii\.[a-z0-9._:-]{1,96}$/.test(input.eventType) ||
            (input.subjectRef !== undefined && !validOpaqueRef(input.subjectRef)) ||
            (input.metadata !== undefined && !onlyKeys(input.metadata,
              ['requestId','reasonCode','stateVersion','evidenceDigest'])) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_AUDIT_RECEIPT_INVALID');
        if (input.metadata && Object.entries(input.metadata).some(([key, value]) =>
          key === 'stateVersion' ? !Number.isSafeInteger(value) || value < 0
            : typeof value !== 'string' || value.length > 128 || value.trim() !== value ||
              (key === 'evidenceDigest' && !/^[a-f0-9]{64}$/.test(value)))) {
          throw new Error('DII_AUDIT_METADATA_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId, input.eventType, input.subjectRef ?? null, input.metadata ?? {}]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const auditSubject = json([input.subjectRef ?? null, input.metadata ?? {}]);
        const preparedAudit = await this._prepareAudit(input.tenantId, input.eventType, auditSubject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result;
            return;
          }
          result = this._commitAudit(preparedAudit);
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'readDiiAuditHistory': {
        if (!onlyKeys(input, ['tenantId','afterReceiptId','limit']) ||
            (input.afterReceiptId !== undefined && (typeof input.afterReceiptId !== 'string' || input.afterReceiptId.length > 256)) ||
            (input.limit !== undefined && !Number.isInteger(input.limit))) throw new Error('DII_AUDIT_HISTORY_QUERY_INVALID');
        const limit = Number.isInteger(input.limit) ? Math.min(100, Math.max(1, input.limit)) : 50;
        const rows = this.ctx.storage.sql.exec(
          "SELECT sequence,receipt_id,event_type,digest,created_at FROM audit_events WHERE event_type LIKE 'dii.%' AND sequence > ? ORDER BY sequence ASC LIMIT ?",
          this._sequenceAfter(input.afterReceiptId), limit,
        ).toArray();
        return { events: rows.map(row => ({ receiptId: row.receipt_id, eventType: row.event_type,
          sequence: row.sequence, digest: row.digest, createdAt: row.created_at, tenantId: input.tenantId })),
          nextAfterReceiptId: rows.length === limit ? rows[rows.length - 1].receipt_id : null };
      }

      case 'verifyDiiAuditHistory': {
        if (!onlyKeys(input, ['tenantId','receiptId']) || typeof input.receiptId !== 'string') {
          throw new Error('DII_AUDIT_VERIFY_INVALID');
        }
        const event = this.ctx.storage.sql.exec(
          'SELECT event_type FROM audit_events WHERE receipt_id = ?', input.receiptId,
        ).toArray()[0];
        if (!event || !event.event_type.startsWith('dii.')) throw new Error('DII_AUDIT_RECEIPT_NOT_FOUND');
        return this._verifyAuditHistory(input);
      }

      case 'exportDiiIdentity': {
        if (!onlyKeys(input, ['tenantId','identityId','idempotencyKey']) ||
            !validOpaqueRef(input.identityId) ||
            typeof input.idempotencyKey !== 'string' || input.idempotencyKey.length < 16 ||
            input.idempotencyKey.length > 256) throw new Error('DII_IDENTITY_EXPORT_INVALID');
        const commandDigest = await digest(json([input.tenantId, input.identityId]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const identity = this._get('dii-identity', input.identityId);
        if (!identity || identity.status === 'deleted') throw new Error('DII_IDENTITY_NOT_FOUND');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.exported', input.identityId);
        let exported;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            exported = retry.result;
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (!latest || latest.status === 'deleted') throw new Error('DII_IDENTITY_NOT_FOUND');
          const proofing = this._get('dii-proofing', input.identityId);
          const receipt = this._commitAudit(preparedAudit);
          exported = { format: 'dii-identity-export-v1',
            identity: { identityId: latest.identityId, subjectRef: latest.subjectRef,
              profile: latest.profile, status: latest.status, statusVersion: latest.statusVersion,
              proofingVersion: latest.proofingVersion, proofingDecision: proofing ?? null },
            exportedAt: nowSeconds(), auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result: exported });
        });
        return exported;
      }

      case 'deleteDiiIdentity': {
        if (!onlyKeys(input, ['tenantId','identityId','expectedStatusVersion','idempotencyKey']) ||
            !validOpaqueRef(input.identityId) || !Number.isSafeInteger(input.expectedStatusVersion) ||
            input.expectedStatusVersion < 1 || typeof input.idempotencyKey !== 'string' ||
            input.idempotencyKey.length < 16 || input.idempotencyKey.length > 256) {
          throw new Error('DII_IDENTITY_DELETE_INVALID');
        }
        const commandDigest = await digest(json([input.tenantId, input.identityId, input.expectedStatusVersion]));
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) {
          if (cached.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
          return cached.result;
        }
        const current = this._get('dii-identity', input.identityId);
        if (!current || current.status !== 'deleted' ||
            current.statusVersion !== input.expectedStatusVersion) {
          // Deletion must be preceded by the versioned lifecycle transition.
          throw new Error('DII_IDENTITY_DELETE_PRECONDITION_FAILED');
        }
        const pendingLifecycle = this.ctx.storage.sql.exec(
          'SELECT value_json FROM state_records WHERE kind = ?', 'dii-lifecycle-outbox',
        ).toArray().some(row => parse(row.value_json)?.identityId === input.identityId);
        if (pendingLifecycle) throw new Error('DII_DOWNSTREAM_LIFECYCLE_PENDING');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'dii.identity.privacy-deleted', input.identityId);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) {
            if (retry.requestDigest !== commandDigest) throw new Error('DII_IDEMPOTENCY_CONFLICT');
            result = retry.result;
            return;
          }
          const latest = this._get('dii-identity', input.identityId);
          if (!latest || latest.status !== 'deleted' ||
              latest.statusVersion !== input.expectedStatusVersion) {
            throw new Error('DII_IDENTITY_DELETE_PRECONDITION_FAILED');
          }
          this._delete('dii-identity', input.identityId);
          this._delete('dii-proofing', input.identityId);
          const linkedIdentity = current;
          if (linkedIdentity.registrationKey) {
            const principalMapping = this._get('mas-identity-principal', input.identityId);
            const registration = this._get('mas-identity', linkedIdentity.registrationKey);
            this._delete('mas-identity-principal', input.identityId);
            // Retain a non-PII registration tombstone so an old request reference
            // cannot replay registration after privacy deletion.
            this._put('mas-identity', linkedIdentity.registrationKey, {
              tenantId: input.tenantId,
              clientId: registration?.clientId ?? principalMapping?.clientId ?? null,
              principalType: registration?.principalType ?? principalMapping?.principalType ?? 'person',
              status: 'deleted', tombstone: true, deletedAt: nowSeconds(),
            });
          }
          const priorRequests = this.ctx.storage.sql.exec(
            'SELECT operation, idempotency_key, result_json FROM idempotency',
          ).toArray();
          for (const row of priorRequests) {
            const value = parse(row.result_json);
            const resultValue = value?.result ?? value;
            const belongsToIdentity = resultValue?.identityId === input.identityId ||
              resultValue?.identity?.identityId === input.identityId ||
              resultValue?.principalRef === input.identityId ||
              resultValue?.publicResult?.principalRef === input.identityId;
            const isCurrentDelete = row.operation === operation && row.idempotency_key === input.idempotencyKey;
            if (belongsToIdentity && !isCurrentDelete) {
              this.ctx.storage.sql.exec(
                'DELETE FROM idempotency WHERE operation = ? AND idempotency_key = ?',
                row.operation, row.idempotency_key,
              );
            }
          }
          const receipt = this._commitAudit(preparedAudit);
          result = { deleted: true, identityId: input.identityId,
            retainedIntegrityReceipt: receipt, deletedAt: nowSeconds() };
          this._remember(operation, input.idempotencyKey, { requestDigest: commandDigest, result });
        });
        return result;
      }

      case 'healthCheckDiiIdentityState': {
        if (!onlyKeys(input, ['tenantId'])) throw new Error('DII_IDENTITY_STATE_HEALTH_INVALID');
        const base = await this._executeOperation('healthCheck', input);
        const blockers = base.blockers.filter(code =>
          code !== 'full-portable-authority-conformance-pending' &&
          code !== 'independent-security-assessment-pending');
        blockers.push('dii-identity-state-runtime-conformance-pending');
        return {
          status: blockers.length === 0 ? 'ready' : 'degraded',
          contractVersion: '0.4.0',
          guarantees: {
            signerRuntime: base.guarantees.signerRuntime === true,
            independentWitness: base.guarantees.independentWitness === true,
            witnessTenantIsolation: base.guarantees.witnessTenantIsolation === true,
            immutableArchive: base.guarantees.immutableArchive === true,
            encryptedArchive: base.guarantees.encryptedArchive === true,
            pointInTimeRecovery: base.guarantees.pointInTimeRecovery === true,
            archiveConsistent: base.guarantees.archiveConsistent === true,
          },
          blockers,
        };
      }

      case 'healthCheck': {
        let signerReady = false;
        const signer = this.env.DII_SIGNER;
        const signerSecret = this.env.DII_SIGNER_SHARED_SECRET;
        if (signer && typeof signerSecret === 'string' &&
            signerSecret.length >= 32 && signerSecret.length <= 512) {
          try {
            const response = await signer.fetch(new Request(
              'https://metadusk-dii-signer/internal/signing/v1/health',
              { method: 'GET', headers: { 'x-mdi-signer-authorization': signerSecret }, redirect: 'manual' },
            ));
            if (response.ok) {
              const health = await readBoundedJsonResponse(response, 8192);
              signerReady = health?.status === 'ready' &&
                typeof health.activeKid === 'string' &&
                /^[A-Za-z0-9._-]{1,128}$/.test(health.activeKid);
            } else {
              await response.body?.cancel();
            }
          } catch {
            signerReady = false;
          }
        }

        let witnessHealth = null;
        try {
          witnessHealth = await this._callWitness('health', { tenantId: input.tenantId });
        } catch {
          witnessHealth = null;
        }
        const witnessReady = validObject(witnessHealth) && witnessHealth.status === 'ready' &&
          witnessHealth.tenantIsolation === true && witnessHealth.durable === true &&
          witnessHealth.atomicCompareAndSet === true && witnessHealth.immutableArchive === true &&
          witnessHealth.encryptedArchive === true && witnessHealth.pointInTimeRecovery === true &&
          witnessHealth.encryptedTable === true && witnessHealth.archiveConsistent === true;
        const blockers = [];
        if (!signerReady || !witnessReady) {
          blockers.push('signer-and-witness-runtime-not-configured-or-qualified');
        }
        blockers.push('backup-and-restore-not-qualified',
          'full-portable-authority-conformance-pending', 'independent-security-assessment-pending');
        return {
          status: blockers.length === 0 ? 'ready' : 'degraded',
          contractVersion: CONTRACT_VERSION,
          guarantees: {
            signerRuntime: signerReady,
            independentWitness: witnessReady,
            witnessTenantIsolation: witnessReady,
            immutableArchive: witnessReady && witnessHealth.immutableArchive,
            encryptedArchive: witnessReady && witnessHealth.encryptedArchive,
            pointInTimeRecovery: witnessReady && witnessHealth.pointInTimeRecovery,
            archiveConsistent: witnessReady && witnessHealth.archiveConsistent,
          },
          blockers,
        };
      }

      case 'registerCredential': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        if (typeof input.credentialId !== 'string' || typeof input.subject !== 'string' ||
            !validPublicHolderJwk(input.holderPublicJwk)) {
          throw new Error('CREDENTIAL_REGISTRATION_INVALID');
        }
        const existing = this._get('credential', input.credentialId);
        if (existing) {
          if (existing.subject !== input.subject || json(existing.holderPublicJwk) !== json(input.holderPublicJwk)) {
            throw new Error('CREDENTIAL_ID_CONFLICT');
          }
          return { credentialId: existing.credentialId, subject: existing.subject,
            status: existing.status, statusVersion: existing.statusVersion, auditReceipt: existing.auditReceipt };
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'credential.issued', input.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { result = retry; return; }
          const latest = this._get('credential', input.credentialId);
          if (latest) {
            if (latest.subject !== input.subject || json(latest.holderPublicJwk) !== json(input.holderPublicJwk)) {
              throw new Error('CREDENTIAL_ID_CONFLICT');
            }
            result = { credentialId: latest.credentialId, subject: latest.subject,
              status: latest.status, statusVersion: latest.statusVersion, auditReceipt: latest.auditReceipt };
            return;
          }
          const receipt = this._commitAudit(preparedAudit);
          const credential = { credentialId: input.credentialId, subject: input.subject,
            holderPublicJwk: input.holderPublicJwk, proofingReference: input.proofingReference,
            assuranceLevel: input.assuranceLevel, verifiedAt: input.verifiedAt,
            status: 'active', statusVersion: 1, authenticatorSignCount: 0,
            auditReceipt: receipt, createdAt: nowSeconds() };
          result = { credentialId: credential.credentialId, subject: credential.subject,
            status: 'active', statusVersion: 1, auditReceipt: receipt };
          this._put('credential', input.credentialId, credential);
          this._remember(operation, input.idempotencyKey, result);
        });
        return result;
      }

      case 'registerMasIdentity': {
        const { clientId, registrationRequestRef, principalType, identity } = input;
        if (typeof clientId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(clientId) ||
            typeof registrationRequestRef !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(registrationRequestRef) ||
            principalType !== 'person' || !validObject(identity) ||
            Object.keys(identity).some(key => !['email', 'displayName'].includes(key)) ||
            typeof identity.email !== 'string' || identity.email.length < 3 || identity.email.length > 254 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identity.email) ||
            identity.email !== identity.email.trim().toLowerCase() || /[\u0000-\u001f\u007f]/.test(identity.email) ||
            typeof identity.displayName !== 'string' || identity.displayName.trim() !== identity.displayName ||
            identity.displayName.length < 1 || identity.displayName.length > 100) {
          throw new Error('MAS_IDENTITY_REGISTRATION_INVALID');
        }
        const identityJson = json(identity);
        const identityDigest = await digest(identityJson);
        const tupleDigest = await digest(json([input.tenantId, clientId, registrationRequestRef]));
        const idempotencyKey = 'mas-' + tupleDigest;
        const cached = this._idempotent(operation, idempotencyKey);
        if (cached) {
          if (cached.identityDigest !== identityDigest || cached.principalType !== principalType) {
            return { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
          }
          return cached.publicResult;
        }
        const existing = this._get('mas-identity', tupleDigest);
        if (existing) {
          if (existing.identityDigest !== identityDigest || existing.principalType !== principalType) {
            return { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
          }
          return existing.publicResult;
        }
        const duplicateEmail = this.ctx.storage.sql.exec(
          "SELECT record_key FROM state_records WHERE (kind = ? AND lower(trim(json_extract(value_json, '$.identity.email'))) = ?) OR (kind = ? AND lower(trim(json_extract(value_json, '$.profile.primaryEmail'))) = ?) LIMIT 1",
          'mas-identity', identity.email, 'dii-identity', identity.email,
        ).toArray()[0];
        if (duplicateEmail) {
          return { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
        }
        const preparedAudit = await this._prepareAudit(input.tenantId, 'mas.identity.registered', tupleDigest);
        const preparedDiiAudit = await this._prepareAudit(input.tenantId, 'dii.identity.created', tupleDigest);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, idempotencyKey);
          if (retry) {
            result = retry.identityDigest === identityDigest && retry.principalType === principalType
              ? retry.publicResult
              : { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
            return;
          }
          const latest = this._get('mas-identity', tupleDigest);
          if (latest) {
            result = latest.identityDigest === identityDigest && latest.principalType === principalType
              ? latest.publicResult
              : { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
            return;
          }
          const duplicateEmail = this.ctx.storage.sql.exec(
            "SELECT record_key FROM state_records WHERE (kind = ? AND lower(trim(json_extract(value_json, '$.identity.email'))) = ?) OR (kind = ? AND lower(trim(json_extract(value_json, '$.profile.primaryEmail'))) = ?) LIMIT 1",
            'mas-identity', identity.email, 'dii-identity', identity.email,
          ).toArray()[0];
          if (duplicateEmail) {
            result = { tenantId: input.tenantId, clientId, registrationRequestRef, status: 'conflict' };
            return;
          }
          const principalRef = 'dii_prn_' + randomToken(24);
          const subjectRef = 'dii_sub_' + randomToken(24);
          const receipt = this._commitAudit(preparedAudit);
          const diiReceipt = this._commitAudit(preparedDiiAudit);
          const publicResult = {
            tenantId: input.tenantId, clientId, registrationRequestRef,
            status: 'created', principalRef, subjectRef, auditReceipt: receipt,
          };
          this._put('mas-identity', tupleDigest, {
            tenantId: input.tenantId, clientId, registrationRequestRef, principalType, identity,
            identityDigest, principalRef, subjectRef, status: 'active', publicResult,
            auditReceipt: receipt, createdAt: nowSeconds(),
          });
          this._put('mas-identity-principal', principalRef, {
            tenantId: input.tenantId, clientId, principalType, principalRef, subjectRef,
            registrationKey: tupleDigest, status: 'active',
          });
          // MAS registration establishes the authentication principal; DII remains
          // the identity authority and stores the matching lifecycle/profile record.
          this._put('dii-identity', principalRef, {
            identityId: principalRef, subjectRef, tenantId: input.tenantId, clientId, principalType,
            profile: { displayName: identity.displayName, primaryEmail: identity.email },
            status: 'active', statusVersion: 1, proofingVersion: 0,
            requestDigest: identityDigest, registrationKey: tupleDigest,
            createdAt: nowSeconds(), updatedAt: nowSeconds(), auditReceipt: diiReceipt,
          });
          this._remember(operation, idempotencyKey, { identityDigest, principalType, publicResult });
          result = publicResult;
        });
        return result;
      }

      case 'resolveMasIdentity': {
        const { tenantId, principalType, principalRef, clientId } = input;
        if (typeof tenantId !== 'string' || !TENANT.test(tenantId) ||
            typeof clientId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(clientId) ||
            typeof principalRef !== 'string' || !/^dii_prn_[A-Za-z0-9_-]{32,128}$/.test(principalRef) ||
            !['person', 'service', 'organisation'].includes(principalType)) {
          throw new Error('MAS_IDENTITY_RESOLUTION_INVALID');
        }
        if (principalType !== 'person') {
          return { tenantId, principalType, principalRef, clientId, status: 'not_found' };
        }
        let mapping = this._get('mas-identity-principal', principalRef);
        if (!mapping) {
          // Backfill the principal index for records created before this resolver
          // was introduced. The original registration record remains authoritative.
          const legacy = this.ctx.storage.sql.exec(
            'SELECT record_key, value_json FROM state_records WHERE kind = ?',
            'mas-identity',
          ).toArray().map(item => ({ key: item.record_key, value: parse(item.value_json) }))
            .filter(item => item.value?.principalRef === principalRef);
          if (legacy.length > 1) {
            return { tenantId, principalType, principalRef, clientId, status: 'ambiguous' };
          }
          if (legacy.length === 1) {
            const item = legacy[0];
            const row = item.value;
            mapping = {
              tenantId: row.tenantId ?? row.publicResult?.tenantId, clientId: row.clientId,
              principalType: row.principalType, principalRef: row.principalRef,
              subjectRef: row.subjectRef, registrationKey: item.key, status: row.status ?? 'active',
            };
            this.ctx.storage.transactionSync(() => {
              this._put('mas-identity-principal', principalRef, mapping);
              if (!this._get('dii-identity', principalRef) && row.identity &&
                  typeof row.identity.email === 'string' && typeof row.identity.displayName === 'string') {
                this._put('dii-identity', principalRef, {
                  identityId: principalRef, subjectRef: row.subjectRef,
                  profile: { displayName: row.identity.displayName, primaryEmail: row.identity.email },
                  status: row.status === 'active' ? 'active' : row.status === 'deleted' ? 'deleted' : 'suspended',
                  statusVersion: row.status === 'active' ? 1 : 2, proofingVersion: 0,
                  requestDigest: row.identityDigest, registrationKey: item.key,
                  createdAt: row.createdAt ?? nowSeconds(), updatedAt: row.createdAt ?? nowSeconds(),
                  auditReceipt: row.auditReceipt,
                });
              }
            });
          }
        }
        if (mapping && mapping.tenantId === tenantId && mapping.clientId === clientId &&
            mapping.principalType === principalType && mapping.principalRef === principalRef &&
            !this._get('dii-identity', principalRef)) {
          const legacyRows = this.ctx.storage.sql.exec(
            'SELECT record_key, value_json FROM state_records WHERE kind = ?', 'mas-identity',
          ).toArray().map(item => ({ key: item.record_key, value: parse(item.value_json) }))
            .filter(item => item.value?.principalRef === principalRef);
          if (legacyRows.length === 1) {
            const item = legacyRows[0];
            const row = item.value;
            if (row.tenantId === tenantId && row.clientId === clientId && row.identity &&
                typeof row.identity.email === 'string' && typeof row.identity.displayName === 'string') {
              this.ctx.storage.transactionSync(() => {
                const currentMapping = this._get('mas-identity-principal', principalRef) ?? mapping;
                currentMapping.registrationKey = item.key;
                this._put('mas-identity-principal', principalRef, currentMapping);
                if (!this._get('dii-identity', principalRef)) {
                  this._put('dii-identity', principalRef, {
                    identityId: principalRef, subjectRef: row.subjectRef,
                    profile: { displayName: row.identity.displayName, primaryEmail: row.identity.email },
                    status: row.status === 'active' ? 'active' : row.status === 'deleted' ? 'deleted' : 'suspended',
                    statusVersion: row.status === 'active' ? 1 : 2, proofingVersion: 0,
                    requestDigest: row.identityDigest, registrationKey: item.key,
                    createdAt: row.createdAt ?? nowSeconds(), updatedAt: row.createdAt ?? nowSeconds(),
                    auditReceipt: row.auditReceipt,
                  });
                }
              });
            }
          }
        }
        if (!mapping || mapping.tenantId !== tenantId || mapping.clientId !== clientId ||
            mapping.principalType !== principalType || mapping.principalRef !== principalRef) {
          return { tenantId, principalType, principalRef, clientId, status: 'not_found' };
        }
        if (mapping.status !== 'active' || typeof mapping.subjectRef !== 'string' || !mapping.subjectRef) {
          return { tenantId, principalType, principalRef, clientId, status: 'disabled' };
        }
        return { tenantId, principalType, principalRef, clientId, status: 'active', subjectRef: mapping.subjectRef };
      }

      case 'consumeMasServiceNonce': {
        const { scope, keyId, nonce, expiresAt, correlationId } = input;
        if (!['dii.mas.registration', 'dii.mas.subject-resolution', 'dii.mas.subject-reference-status'].includes(scope) ||
            typeof keyId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(keyId) ||
            typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{16,256}$/.test(nonce) ||
            typeof correlationId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(correlationId) ||
            !Number.isSafeInteger(expiresAt) || expiresAt <= nowSeconds() ||
            expiresAt > nowSeconds() + 300) {
          throw new Error('MAS_SERVICE_NONCE_INVALID');
        }
        const nonceKey = await digest(json([scope, keyId, nonce]));
        const preparedAudit = await this._prepareAudit(input.tenantId, 'mas.service_nonce.consumed', nonceKey);
        let consumed = false;
        let auditReceipt = null;
        this.ctx.storage.transactionSync(() => {
          if (this._get('mas-service-nonce', nonceKey)) return;
          auditReceipt = this._commitAudit(preparedAudit);
          this._put('mas-service-nonce', nonceKey, {
            scope, keyId, correlationId, consumedAt: nowSeconds(), auditReceipt,
          }, expiresAt);
          consumed = true;
        });
        return { consumed, ...(auditReceipt ? { auditReceipt } : {}) };
      }

      case 'getCredentialStatus': {
        const credential = this._get('credential', input.credentialId);
        if (!credential) return { status: 'not-found', statusVersion: 0 };
        return { status: credential.status, statusVersion: credential.statusVersion };
      }

      case 'createHolderChallenge': {
        const credential = this._get('credential', input.credentialId);
        if (!credential || credential.statusVersion !== input.expectedStatusVersion ||
            !Array.isArray(input.allowedStatuses) || !input.allowedStatuses.includes(credential.status)) {
          throw new Error('CREDENTIAL_STATUS_CHANGED');
        }
        const challengeId = crypto.randomUUID();
        const challenge = randomToken(32);
        const expiresAt = Math.min(nowSeconds() + 180, nowSeconds() + 300);
        this._put('challenge', challengeId, {
          challengeHash: await digest(challenge), credentialId: input.credentialId,
          expectedStatusVersion: input.expectedStatusVersion, allowedStatuses: input.allowedStatuses,
          allowedOrigins: input.allowedOrigins, rpId: input.rpId, purpose: input.purpose,
          expiresAt, consumed: false,
        }, expiresAt);
        return { challengeId, challenge, expiresAt };
      }

      case 'consumeHolderChallenge': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const challenge = this._get('challenge', input.challengeId);
        const credential = this._get('credential', input.credentialId);
        const challengeHash = await digest(input.challenge ?? '');
        if (!challenge || !credential || challenge.consumed ||
            challenge.credentialId !== input.credentialId ||
            challenge.challengeHash !== challengeHash ||
            challenge.expectedStatusVersion !== input.expectedStatusVersion ||
            credential.statusVersion !== input.expectedStatusVersion ||
            !challenge.allowedStatuses.includes(credential.status) ||
            !Array.isArray(input.allowedOrigins) ||
            !input.allowedOrigins.every(origin => challenge.allowedOrigins.includes(origin)) ||
            input.rpId !== challenge.rpId ||
            !Number.isInteger(input.authenticatorSignCount) || input.authenticatorSignCount < 0) {
          return { consumed: false };
        }
        const previous = credential.authenticatorSignCount ?? 0;
        const presented = input.authenticatorSignCount;
        if (previous > 0 && presented > 0 && presented <= previous) return { consumed: false };
        const counterMode = presented === 0 ? 'zero-counter' : 'monotonic';
        const preparedAudit = await this._prepareAudit(input.tenantId,
          input.auditEvent ?? 'credential.presented', credential.subject);
        let result = { consumed: false };
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { result = retry; return; }
          const latestChallenge = this._get('challenge', input.challengeId);
          const latestCredential = this._get('credential', input.credentialId);
          if (!latestChallenge || !latestCredential || latestChallenge.consumed ||
              latestChallenge.credentialId !== input.credentialId ||
              latestChallenge.challengeHash !== challengeHash ||
              latestChallenge.expectedStatusVersion !== input.expectedStatusVersion ||
              latestCredential.statusVersion !== input.expectedStatusVersion ||
              !latestChallenge.allowedStatuses.includes(latestCredential.status) ||
              ((latestCredential.authenticatorSignCount ?? 0) > 0 && presented > 0 &&
                presented <= latestCredential.authenticatorSignCount)) return;
          const receipt = this._commitAudit(preparedAudit);
          latestChallenge.consumed = true;
          latestCredential.authenticatorSignCount = presented;
          this._put('challenge', input.challengeId, latestChallenge, latestChallenge.expiresAt);
          this._put('credential', input.credentialId, latestCredential);
          result = { consumed: true, authenticatorCredentialBound: true,
            authenticatorCounterAccepted: true, authenticatorCounterMode: counterMode, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, result);
        });
        return result;
      }

      case 'revokeCredential': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const credential = this._get('credential', input.credentialId);
        if (!credential || credential.statusVersion !== input.expectedStatusVersion ||
            !['active', 'suspended'].includes(credential.status)) throw new Error('CREDENTIAL_STATUS_CHANGED');
        const previousStatusVersion = credential.statusVersion;
        credential.status = 'revoked';
        credential.statusVersion += 1;
        const preparedAudit = await this._prepareAudit(input.tenantId, 'credential.revoked', credential.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { result = retry; return; }
          const latest = this._get('credential', input.credentialId);
          if (!latest || latest.statusVersion !== input.expectedStatusVersion ||
              !['active', 'suspended'].includes(latest.status)) throw new Error('CREDENTIAL_STATUS_CHANGED');
          const prior = latest.statusVersion;
          latest.status = 'revoked';
          latest.statusVersion += 1;
          const receipt = this._commitAudit(preparedAudit);
          this._put('credential', input.credentialId, latest);
          this._revokeSubjectSessions(latest.subject);
          result = { status: 'revoked', previousStatusVersion: prior,
            statusVersion: latest.statusVersion, sessionsRevoked: true, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, result);
        });
        return result;
      }

      case 'recoverCredential': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const previous = this._get('credential', input.previousCredentialId);
        if (!previous || previous.statusVersion !== input.expectedPreviousStatusVersion ||
            !['active', 'suspended', 'revoked'].includes(previous.status) ||
            previous.subject !== input.subject || previous.status === 'deleted') {
          throw new Error('RECOVERY_PRECONDITION_FAILED');
        }
        if (!validPublicHolderJwk(input.newHolderPublicJwk) ||
            json(input.newHolderPublicJwk) === json(previous.holderPublicJwk)) {
          throw new Error('RECOVERY_HOLDER_KEY_INVALID');
        }
        if (this._get('credential', input.newCredentialId)) throw new Error('RECOVERY_CREDENTIAL_CONFLICT');
        const previousStatusVersion = previous.statusVersion;
        previous.status = 'revoked';
        previous.statusVersion += 1;
        const replacement = { credentialId: input.newCredentialId, subject: input.subject,
          holderPublicJwk: input.newHolderPublicJwk, proofingReference: input.proofingReference,
          assuranceLevel: input.assuranceLevel, verifiedAt: input.verifiedAt,
          status: 'active', statusVersion: 1, authenticatorSignCount: 0, createdAt: nowSeconds() };
        const preparedAudit = await this._prepareAudit(input.tenantId, 'credential.recovered', input.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { result = retry; return; }
          const latestPrevious = this._get('credential', input.previousCredentialId);
          if (!latestPrevious || latestPrevious.statusVersion !== input.expectedPreviousStatusVersion ||
              latestPrevious.subject !== input.subject || latestPrevious.status === 'deleted' ||
              this._get('credential', input.newCredentialId)) throw new Error('RECOVERY_PRECONDITION_FAILED');
          const prior = latestPrevious.statusVersion;
          latestPrevious.status = 'revoked';
          latestPrevious.statusVersion += 1;
          const receipt = this._commitAudit(preparedAudit);
          replacement.auditReceipt = receipt;
          this._put('credential', input.previousCredentialId, latestPrevious);
          this._put('credential', input.newCredentialId, replacement);
          this._revokeSubjectSessions(input.subject);
          result = { credentialId: replacement.credentialId, subject: replacement.subject,
            status: 'active', statusVersion: 1, previousCredentialStatus: 'revoked',
            previousStatusVersion: prior, previousSessionsRevoked: true, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, result);
        });
        return result;
      }

      case 'rotateHolderKey': {
        const idempotencyKey = typeof input.idempotencyKey === 'string' &&
          input.idempotencyKey.length >= 8 && input.idempotencyKey.length <= 256
          ? input.idempotencyKey
          : await digest(json([input.tenantId, input.credentialId, input.expectedStatusVersion, input.newHolderPublicJwk]));
        const cached = this._idempotent(operation, idempotencyKey);
        if (cached) return cached;
        const credential = this._get('credential', input.credentialId);
        if (!credential || credential.statusVersion !== input.expectedStatusVersion ||
            credential.status !== 'active' || !validPublicHolderJwk(input.newHolderPublicJwk) ||
            json(input.newHolderPublicJwk) === json(credential.holderPublicJwk)) throw new Error('HOLDER_KEY_ROTATION_INVALID');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'credential.holder-key-rotated', credential.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, idempotencyKey);
          if (retry) { result = retry; return; }
          const latest = this._get('credential', input.credentialId);
          if (!latest || latest.statusVersion !== input.expectedStatusVersion || latest.status !== 'active') {
            throw new Error('HOLDER_KEY_ROTATION_INVALID');
          }
          latest.holderPublicJwk = input.newHolderPublicJwk;
          latest.authenticatorSignCount = 0;
          latest.statusVersion += 1;
          const receipt = this._commitAudit(preparedAudit);
          this._put('credential', input.credentialId, latest);
          result = { status: 'active', statusVersion: latest.statusVersion, auditReceipt: receipt };
          this._remember(operation, idempotencyKey, result);
        });
        return result;
      }

      case 'revokeAllSessions': {
        const idempotencyKey = typeof input.idempotencyKey === 'string' &&
          input.idempotencyKey.length >= 8 && input.idempotencyKey.length <= 256
          ? input.idempotencyKey
          : crypto.randomUUID();
        const cached = this._idempotent(operation, idempotencyKey);
        if (cached) return cached;
        const preparedAudit = await this._prepareAudit(input.tenantId, 'sessions.revoked', input.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, idempotencyKey);
          if (retry) { result = retry; return; }
          this._revokeSubjectSessions(input.subject);
          const receipt = this._commitAudit(preparedAudit);
          result = { revoked: true, auditReceipt: receipt };
          this._remember(operation, idempotencyKey, result);
        });
        return result;
      }

      case 'appendAuditEvent': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const preparedAudit = await this._prepareAudit(input.tenantId, input.eventType, input.subject ?? null);
        let receipt;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { receipt = retry; return; }
          receipt = this._commitAudit(preparedAudit);
          this._remember(operation, input.idempotencyKey, receipt);
        });
        return receipt;
      }

      case 'readAuditHistory': {
        const limit = Number.isInteger(input.limit) ? Math.min(100, Math.max(1, input.limit)) : 50;
        const rows = this.ctx.storage.sql.exec(
          'SELECT sequence,receipt_id,event_type,subject,digest,created_at FROM audit_events WHERE sequence > ? ORDER BY sequence ASC LIMIT ?',
          this._sequenceAfter(input.afterReceiptId), limit,
        ).toArray();
        return { events: rows.map(row => ({ receiptId: row.receipt_id, eventType: row.event_type,
          sequence: row.sequence, digest: row.digest, createdAt: row.created_at, tenantId: input.tenantId })),
          nextAfterReceiptId: rows.length === limit ? rows[rows.length - 1].receipt_id : null };
      }

      case 'verifyAuditHistory':
        return this._verifyAuditHistory(input);

      case 'exportIdentity': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const preparedAudit = await this._prepareAudit(input.tenantId, 'identity.exported', input.subject);
        let exported;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { exported = retry; return; }
          const authorizedCredential = this._get('credential', input.credentialId);
          if (!authorizedCredential || authorizedCredential.subject !== input.subject ||
              !['active', 'suspended'].includes(authorizedCredential.status)) {
            throw new Error('IDENTITY_NOT_FOUND_OR_INACTIVE');
          }
          const rows = this.ctx.storage.sql.exec(
            'SELECT record_key, value_json FROM state_records WHERE kind = ?', 'credential',
          ).toArray();
          const credentials = rows.map(row => parse(row.value_json))
            .filter(item => item?.subject === input.subject && ['active', 'suspended', 'revoked'].includes(item.status))
            .map(item => ({
              credentialId: item.credentialId,
              status: item.status,
              statusVersion: item.statusVersion,
              holderPublicJwk: item.holderPublicJwk,
              assuranceLevel: item.assuranceLevel,
              verifiedAt: item.verifiedAt,
            }));
          const receipt = this._commitAudit(preparedAudit);
          exported = {
            exportId: crypto.randomUUID(),
            package: { format: 'dii-portable-identity-v1', identity: { subject: input.subject, credentials } },
            createdAt: nowSeconds(),
            auditReceipt: receipt,
          };
          this._remember(operation, input.idempotencyKey, exported);
        });
        return exported;
      }

      case 'deleteIdentity': {
        const cached = this._idempotent(operation, input.idempotencyKey);
        if (cached) return cached;
        const credential = this._get('credential', input.credentialId);
        if (!credential || credential.subject !== input.subject ||
            credential.statusVersion !== input.expectedStatusVersion) throw new Error('IDENTITY_DELETE_PRECONDITION_FAILED');
        const preparedAudit = await this._prepareAudit(input.tenantId, 'identity.deleted', input.subject);
        let result;
        this.ctx.storage.transactionSync(() => {
          const retry = this._idempotent(operation, input.idempotencyKey);
          if (retry) { result = retry; return; }
          const latest = this._get('credential', input.credentialId);
          if (!latest || latest.subject !== input.subject ||
              latest.statusVersion !== input.expectedStatusVersion) throw new Error('IDENTITY_DELETE_PRECONDITION_FAILED');
          const previousStatusVersion = latest.statusVersion;
          const receipt = this._commitAudit(preparedAudit);
          this._deleteSubjectCredentials(input.subject);
          this._revokeSubjectSessions(input.subject);
          this._deleteSubjectOidcIdentity(input.subject);
          this._deleteSubjectIdempotency(input.subject);
          result = { deleted: true, deletedAt: nowSeconds(), retentionExceptions: [],
            previousStatusVersion, sessionsRevoked: true, auditReceipt: receipt };
          this._remember(operation, input.idempotencyKey, result);
        });
        return result;
      }

      case 'createOAuthState':
      case 'createAuthorizationCode':
      case 'createOidcSession': {
        const key = operation === 'createOAuthState' ? input.stateHash :
          operation === 'createAuthorizationCode' ? input.codeHash : input.sessionHash;
        if (typeof key !== 'string' || key.length < 16 || key.length > 512 || !validObject(input.value)) {
          throw new Error('OIDC_STATE_INVALID');
        }
        const kind = operation === 'createOAuthState' ? 'oauth-state' :
          operation === 'createAuthorizationCode' ? 'authorization-code' : 'oidc-session';
        const expiry = Number.isInteger(input.expiresAt) ? input.expiresAt : null;
        this.ctx.storage.transactionSync(() => {
          if (this._get(kind, key)) throw new Error('OIDC_STATE_ALREADY_EXISTS');
          this._put(kind, key, input.value, expiry);
        });
        return { created: true };
      }

      case 'consumeOAuthState':
      case 'redeemAuthorizationCode': {
        const key = operation === 'consumeOAuthState' ? input.stateHash : input.codeHash;
        const kind = operation === 'consumeOAuthState' ? 'oauth-state' : 'authorization-code';
        let value = null;
        this.ctx.storage.transactionSync(() => {
          const current = this._get(kind, key);
          if (!current) return;
          if (operation === 'redeemAuthorizationCode' &&
              (current.clientId !== input.clientId || current.redirectUri !== input.redirectUri)) return;
          value = current;
          this._delete(kind, key);
        });
        return value;
      }

      case 'recordIssuedToken':
        this._put('issued-token', input.jti, { identityId: input.identityId, clientId: input.clientId,
          expiresAt: input.expiresAt }, input.expiresAt);
        return { recorded: true };

      case 'isTokenRevoked': {
        const token = this._get('revoked-token', input.jti);
        return token !== null;
      }

      case 'revokeToken':
        this._put('revoked-token', input.jti, { clientId: input.clientId, tokenUse: input.tokenUse,
          expiresAt: input.expiresAt }, input.expiresAt);
        return { revoked: true };

      case 'getConsent':
        return this._get('consent', json([input.identityId, input.clientId]));

      case 'saveConsent':
        this._put('consent', json([input.identityId, input.clientId]), { identityId: input.identityId,
          clientId: input.clientId, scopes: input.scopes, updatedAt: nowSeconds() });
        return { saved: true };

      case 'revokeConsent':
        this._delete('consent', json([input.identityId, input.clientId]));
        return { revoked: true };

      case 'listConsents': {
        const rows = this.ctx.storage.sql.exec(
          'SELECT value_json FROM state_records WHERE kind = ?',
          'consent',
        ).toArray();
        return rows.map(row => parse(row.value_json)).filter(item => item?.identityId === input.identityId);
      }

      case 'getOidcSession':
        return this._get('oidc-session', input.sessionHash);

      case 'deleteOidcSession':
        this._delete('oidc-session', input.sessionHash);
        return { deleted: true };

      case 'saveOidcIdentity':
        this._put('oidc-identity', input.subject, input.value);
        return { saved: true };

      case 'getOidcIdentity':
        return this._get('oidc-identity', input.subject);

      default:
        throw new Error('AUTHORITY_OPERATION_NOT_IMPLEMENTED');
    }
  }

  async execute(operation, input) {
    if (operation === 'verifyAuditHistory' || operation === 'verifyDiiAuditHistory') {
      const task = this.auditSyncPromise.catch(() => undefined)
        .then(() => this._executeOperation(operation, input));
      this.auditSyncPromise = task;
      return task;
    }
    const result = await this._executeOperation(operation, input);
    if (AUDITED_OPERATIONS.has(operation)) {
      const receiptIds = new Set();
      if (typeof result?.receiptId === 'string') receiptIds.add(result.receiptId);
      for (const [key, value] of Object.entries(validObject(result) ? result : {})) {
        if (/Receipt$/.test(key) && validObject(value) && typeof value.receiptId === 'string') {
          receiptIds.add(value.receiptId);
        }
      }
      if (receiptIds.size > 0) {
        const task = this.auditSyncPromise.catch(() => undefined).then(async () => {
          for (const receiptId of receiptIds) {
            await this._verifyAuditHistory({ tenantId: input.tenantId, receiptId });
          }
        });
        this.auditSyncPromise = task;
        await task;
      }
    }
    return result;
  }

  _sequenceAfter(receiptId) {
    if (receiptId === null || receiptId === undefined) return 0;
    const row = this.ctx.storage.sql.exec(
      'SELECT sequence FROM audit_events WHERE receipt_id = ?', receiptId,
    ).toArray()[0];
    return row?.sequence ?? 0;
  }

  _revokeSubjectSessions(subject) {
    const identityRecord = this._get('oidc-identity', subject);
    const identityIds = new Set([subject, identityRecord?.identityId, identityRecord?.id]
      .filter(value => typeof value === 'string' && value.length > 0));
    for (const kind of ['oidc-session', 'oauth-state', 'authorization-code', 'issued-token']) {
      const rows = this.ctx.storage.sql.exec(
        'SELECT record_key FROM state_records WHERE kind = ?', kind,
      ).toArray();
      for (const row of rows) {
        const value = this._get(kind, row.record_key);
        const identity = value?.identity;
        const matches = value?.subject === subject || identityIds.has(value?.identityId) ||
          identityIds.has(identity?.subject) || identityIds.has(identity?.sub) ||
          identityIds.has(value?.sub);
        if (!matches) continue;
        if (kind === 'issued-token') {
          this._put('revoked-token', row.record_key, {
            clientId: value.clientId ?? null,
            tokenUse: 'all-sessions-revoked',
            expiresAt: value.expiresAt ?? null,
          }, value.expiresAt ?? null);
        }
        this._delete(kind, row.record_key);
      }
    }
  }

  _deleteSubjectCredentials(subject) {
    const rows = this.ctx.storage.sql.exec(
      'SELECT record_key FROM state_records WHERE kind = ?', 'credential',
    ).toArray();
    for (const row of rows) {
      const credential = this._get('credential', row.record_key);
      if (credential?.subject !== subject) continue;
      this._put('credential', row.record_key, {
        credentialId: credential.credentialId,
        status: 'deleted',
        statusVersion: (credential.statusVersion ?? 0) + 1,
        deletedAt: nowSeconds(),
      });
    }
  }

  _deleteSubjectIdempotency(subject) {
    const rows = this.ctx.storage.sql.exec(
      'SELECT operation, idempotency_key, result_json FROM idempotency',
    ).toArray();
    for (const row of rows) {
      const result = parse(row.result_json);
      if (result?.subject === subject || result?.package?.identity?.subject === subject) {
        this.ctx.storage.sql.exec(
          'DELETE FROM idempotency WHERE operation = ? AND idempotency_key = ?',
          row.operation, row.idempotency_key,
        );
      }
    }
  }

  _deleteSubjectOidcIdentity(subject) {
    const identityRecord = this._get('oidc-identity', subject);
    const identityIds = new Set([subject, identityRecord?.identityId, identityRecord?.id]
      .filter(value => typeof value === 'string' && value.length > 0));
    this._delete('oidc-identity', subject);
    const rows = this.ctx.storage.sql.exec(
      'SELECT record_key, value_json FROM state_records WHERE kind = ?', 'consent',
    ).toArray();
    for (const row of rows) {
      const consent = parse(row.value_json);
      if (identityIds.has(consent?.identityId)) this._delete('consent', row.record_key);
    }
  }
}

function constantTimeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return diff === 0;
}

async function readBoundedJson(request, maxBytes = 524288) {
  const contentType = request.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|$)/i.test(contentType)) {
    throw new Error('UNSUPPORTED_MEDIA_TYPE');
  }
  const declared = request.headers.get('content-length');
  if (declared && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) throw new Error('BODY_TOO_LARGE');
  const reader = request.body?.getReader();
  if (!reader) throw new Error('BODY_MISSING');
  const chunks = [];
  let size = 0;
  let complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) { complete = true; break; }
      size += value.byteLength;
      if (size > maxBytes) {
        value.fill(0);
        throw new Error('BODY_TOO_LARGE');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    try {
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } finally {
      bytes.fill(0);
    }
  } finally {
    if (!complete) try { await reader.cancel(); } catch {}
    for (const chunk of chunks) chunk.fill(0);
    try { reader.releaseLock(); } catch {}
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/internal/qualification/signer') {
      if (url.search) return new Response('Not Found', { status: 404 });
      if (request.method !== 'GET') {
        return Response.json({ ok: false, error: 'METHOD_NOT_ALLOWED' }, {
          status: 405, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
        });
      }
      const serviceToken = env.DII_STATE_AUTHORITY_TOKEN;
      if (typeof serviceToken !== 'string' || serviceToken.length < 32 || serviceToken.length > 4096) {
        return Response.json({ ok: false, error: 'SERVICE_AUTH_NOT_CONFIGURED' }, {
          status: 503, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
        });
      }
      if (!constantTimeEqual(request.headers.get('authorization') ?? '', 'Bearer ' + serviceToken)) {
        return Response.json({ ok: false, error: 'UNAUTHORIZED' }, {
          status: 401, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
        });
      }
      try {
        const result = await qualifyDiiSigner(env);
        return Response.json({ ok: true, result }, { headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
      } catch (error) {
        const diagnosticMatch = typeof error?.message === 'string'
          ? error.message.match(/^SIGNER_DIAGNOSTIC_(native_binding_missing|native_http_401|native_http_403|native_http_404|native_http_5xx|native_invalid_content_type|native_response_oversized|native_upstream_error|kms_configuration_missing|kms_configuration_invalid|kms_http_401|kms_http_403|kms_http_404|kms_http_5xx|kms_invalid_content_type|kms_response_oversized|kms_provider_mismatch|kms_keyset_invalid|kms_signature_invalid|kms_upstream_error|kms_health_transport_error|kms_keys_transport_error|kms_sign_transport_error|kms_health_transport_timeout_error|kms_health_transport_network_error|kms_health_transport_unknown_error|kms_keys_transport_timeout_error|kms_keys_transport_network_error|kms_keys_transport_unknown_error|kms_sign_transport_timeout_error|kms_sign_transport_network_error|kms_sign_transport_unknown_error|qualification_auth_rejected|qualification_configuration_invalid|signer_transport_error|signer_response_invalid|signer_response_oversized|signer_response_read_error|signer_upstream_unclassified|signer_key_discovery_invalid|signer_signature_invalid|signer_qualification_internal_error)$/)
          : null;
        return Response.json({ ok: false, error: 'SIGNER_QUALIFICATION_FAILED',
          ...(diagnosticMatch ? { diagnostic: diagnosticMatch[1] } : {}) }, {
          status: 503, headers: { 'cache-control': 'no-store' },
        });
      }
    }
    if (request.method !== 'POST') return new Response('Not Found', { status: 404 });
    const identityStatePrefix = '/v1/dii/identity-state/';
    const portablePrefix = '/v1/dii/portable-identity/';
    const identityStateRoute = url.pathname.startsWith(identityStatePrefix);
    if (!identityStateRoute && !url.pathname.startsWith(portablePrefix)) {
      return new Response('Not Found', { status: 404 });
    }
    const operation = url.pathname.slice(identityStateRoute ? identityStatePrefix.length : portablePrefix.length);
    const allowed = identityStateRoute
      ? DII_IDENTITY_STATE_OPERATIONS
      : new Set([...OPERATIONS].filter(operation => !DII_IDENTITY_STATE_OPERATIONS.has(operation)));
    if (!allowed.has(operation)) return Response.json({ ok: false, error: 'NOT_FOUND' }, { status: 404 });
    const serviceToken = env.DII_STATE_AUTHORITY_TOKEN;
    if (typeof serviceToken !== 'string' || serviceToken.length < 32 || serviceToken.length > 4096) {
      return Response.json({ ok: false, error: 'SERVICE_AUTH_NOT_CONFIGURED' },
        { status: 503, headers: { 'cache-control': 'no-store' } });
    }
    if (!constantTimeEqual(request.headers.get('authorization') ?? '', 'Bearer ' + serviceToken)) {
      return Response.json({ ok: false, error: 'UNAUTHORIZED' },
        { status: 401, headers: { 'cache-control': 'no-store' } });
    }
    let input;
    try { input = await readBoundedJson(request, identityStateRoute ? 32768 : 524288); }
    catch (error) {
      const code = error.message === 'BODY_TOO_LARGE' ? 'BODY_TOO_LARGE'
        : error.message === 'UNSUPPORTED_MEDIA_TYPE' ? 'UNSUPPORTED_MEDIA_TYPE' : 'INVALID_JSON';
      const status = code === 'BODY_TOO_LARGE' ? 413 : code === 'UNSUPPORTED_MEDIA_TYPE' ? 415 : 400;
      return Response.json({ ok: false, error: code },
        { status, headers: { 'cache-control': 'no-store' } });
    }
    if (!validObject(input) || (typeof input.tenantId !== 'string' || !TENANT.test(input.tenantId))) {
      return Response.json({ ok: false, error: 'INVALID_REQUEST' }, { status: 400, headers: { 'cache-control': 'no-store' } });
    }
    try {
      const tenantId = input.tenantId;
      const id = env.TENANT_STATE.idFromName(tenantId);
      const state = env.TENANT_STATE.get(id);
      const result = await state.execute(operation, input);
      return Response.json({ ok: true, result }, { headers: { 'cache-control': 'no-store' } });
    } catch (error) {
      const code = safeStateAuthorityErrorCode(error);
      console.error(JSON.stringify({ event: 'dii_state_authority_failure', operation, code }));
      return Response.json({ ok: false, error: 'AUTHORITY_UNAVAILABLE' }, { status: 503, headers: { 'cache-control': 'no-store' } });
    }
  },
};
