import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createWitnessHandler } from '../aws/dii-audit-witness/handler.mjs';

const template = await readFile(resolve(import.meta.dirname, '../aws/dii-audit-witness/template.yaml'), 'utf8');

const tenantId = 'metadusk-first-party';
const token = 'synthetic-only-witness-token-with-sufficient-entropy-123456';
const isolatedToken = 'synthetic-isolated-witness-token-with-sufficient-entropy-654321';
const keyPair = generateKeyPairSync('ed25519');
const publicJwk = keyPair.publicKey.export({ format: 'jwk' });
const env = {
  DII_AUDIT_WITNESS_TABLE: 'metadusk-dii-audit-witness',
  DII_AUDIT_ARCHIVE_BUCKET: 'metadusk-dii-audit-checkpoints-test',
  DII_AUDIT_ARCHIVE_KMS_KEY_ARN: 'arn:aws:kms:eu-north-1:000000000000:key/test',
  DII_AUDIT_WITNESS_TOKEN_SECRET_ARN: 'arn:aws:secretsmanager:eu-north-1:000000000000:secret:test',
  DII_AUDIT_PUBLIC_KEYS_JSON: JSON.stringify([{ keyId: 'dii-audit-test-key', publicJwk }]),
  DII_AUDIT_RETENTION_DAYS: '365',
};

function commands() {
  return Object.fromEntries([
    'GetCommand','UpdateCommand','DescribeTableCommand','DescribeContinuousBackupsCommand','HeadBucketCommand',
    'HeadObjectCommand','GetObjectCommand','ListObjectsV2Command','GetObjectLockConfigurationCommand','GetBucketVersioningCommand','GetBucketEncryptionCommand','PutObjectCommand','GetSecretValueCommand',
  ].map(name => [name, class { constructor(input) { this.name = name; this.input = input; } }]));
}
function event(operation, body = {}, authorization = 'Bearer ' + token, stage = undefined) {
  return {
    rawPath: (stage ? '/' + stage : '') + '/v1/dii/audit-witness/' + operation,
    requestContext: { http: { method: 'POST' }, ...(stage ? { stage } : {}) },
    headers: { authorization },
    body: JSON.stringify({ tenantId, ...body }),
    isBase64Encoded: false,
  };
}
function checkpoint(overrides = {}, signatureFormat = 'raw', signingPair = keyPair) {
  const value = {
    version: 1, keyId: 'dii-audit-test-key', tenantId, treeSize: 1,
    rootHash: 'a'.repeat(64), issuedAt: Math.floor(Date.now() / 1000),
    ...overrides,
  };
  const payload = JSON.stringify([
    value.version, value.keyId, value.tenantId, value.treeSize,
    value.rootHash, value.issuedAt,
  ]);
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: value.keyId })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    version: value.version, keyId: value.keyId, tenantId: value.tenantId,
    treeSize: value.treeSize, rootHash: value.rootHash, issuedAt: value.issuedAt,
  })).toString('base64url');
  const signingInput = signatureFormat === 'jws' ? header + '.' + claims : payload;
  value.signature = sign(null, Buffer.from(signingInput), signingPair.privateKey).toString('base64url');
  return value;
}
function merkleLeaf(receiptId, sequence, eventDigest, createdAt) {
  const canonical = JSON.stringify([1, tenantId, receiptId, sequence, eventDigest, createdAt]);
  return createHash('sha256').update(Buffer.from([0])).update(Buffer.from(canonical)).digest();
}
function merkleNode(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}
function fixture({ conditionalFailure = false, conditionalWinnerCheckpoint = null, existingCheckpoint = null, additionalPublicKeys = [], archivedCheckpoints = [], healthOverrides = {}, archiveObjectOverrides = {}, isolatedTokenEnabled = false, omitInitialArchive = false } = {}) {
  const calls = [];
  let currentCheckpoint = existingCheckpoint;
  const archives = new Map();
  const archiveKey = checkpoint => `checkpoints/${tenantId}/${String(checkpoint.treeSize).padStart(16, '0')}-${checkpoint.rootHash}.json`;
  const archiveRecord = candidate => ({
    Body: Buffer.from(JSON.stringify({ version: 1, tenantId, checkpoint: candidate, archivedAt: new Date().toISOString() })),
    ObjectLockMode: 'COMPLIANCE',
    ObjectLockRetainUntilDate: new Date(Date.now() + 86400_000),
    Metadata: { tenant: tenantId, treesize: String(candidate.treeSize), roothash: candidate.rootHash },
  });
  if (existingCheckpoint && !omitInitialArchive) archives.set(archiveKey(existingCheckpoint), archiveRecord(existingCheckpoint));
  for (const candidate of archivedCheckpoints) archives.set(archiveKey(candidate), archiveRecord(candidate));
  const cmd = commands();
  const docClient = { async send(command) {
    calls.push(command);
    if (command.name === 'GetCommand') return { Item: currentCheckpoint ? { checkpoint: currentCheckpoint } : null };
    if (command.name === 'UpdateCommand') {
      if (conditionalFailure) {
        if (conditionalWinnerCheckpoint) currentCheckpoint = conditionalWinnerCheckpoint;
        throw Object.assign(new Error('conditional'), { name: 'ConditionalCheckFailedException' });
      }
      return {};
    }
    throw new Error('unexpected DynamoDB command ' + command.name);
  } };
  const ddbClient = { async send(command) {
    calls.push(command);
    if (command.name === 'DescribeTableCommand') return {
      Table: { TableStatus: 'ACTIVE', SSEDescription: { Status: 'ENABLED' }, ...(healthOverrides.table ?? {}) },
    };
    if (command.name === 'DescribeContinuousBackupsCommand') return {
      ContinuousBackupsDescription: {
        PointInTimeRecoveryDescription: { PointInTimeRecoveryStatus: healthOverrides.pointInTimeRecoveryStatus ?? 'ENABLED' },
      },
    };
    throw new Error('unexpected DynamoDB client command ' + command.name);
  } };
  const s3Client = { async send(command) {
    calls.push(command);
    if (command.name === 'HeadBucketCommand') return { $metadata: { httpStatusCode: 200 } };
    if (command.name === 'ListObjectsV2Command') return {
      Contents: [...archives.keys()].map(Key => ({ Key })),
      IsTruncated: false,
    };
    if (command.name === 'HeadObjectCommand') {
      const archived = archives.get(command.input.Key);
      if (!archived) throw Object.assign(new Error('not found'), { name: 'NotFound', $metadata: { httpStatusCode: 404 } });
      return { ...archived, ...archiveObjectOverrides };
    }
    if (command.name === 'GetObjectCommand') {
      const archived = archives.get(command.input.Key);
      if (!archived) throw Object.assign(new Error('not found'), { name: 'NotFound', $metadata: { httpStatusCode: 404 } });
      return { ContentLength: archived.Body.length, Body: { async *[Symbol.asyncIterator]() { const bytes = Buffer.from(archived.Body); for (let offset = 0; offset < bytes.length; offset += 8192) yield bytes.subarray(offset, offset + 8192); } } };
    }
    if (command.name === 'GetObjectLockConfigurationCommand') return {
      ObjectLockConfiguration: healthOverrides.objectLockConfiguration ?? { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: 365 } } },
    };
    if (command.name === 'GetBucketVersioningCommand') return { Status: healthOverrides.versioningStatus ?? 'Enabled' };
    if (command.name === 'GetBucketEncryptionCommand') return {
      ServerSideEncryptionConfiguration: healthOverrides.encryptionConfiguration ?? {
        Rules: [{ ApplyServerSideEncryptionByDefault: {
          SSEAlgorithm: 'aws:kms', KMSMasterKeyID: env.DII_AUDIT_ARCHIVE_KMS_KEY_ARN,
        } }],
      },
    };
    if (command.name === 'PutObjectCommand') {
      archives.set(command.input.Key, {
        Body: Buffer.from(command.input.Body),
        ObjectLockMode: command.input.ObjectLockMode,
        ObjectLockRetainUntilDate: command.input.ObjectLockRetainUntilDate,
        Metadata: {
          tenant: command.input.Metadata.tenant,
          treesize: command.input.Metadata.treeSize,
          roothash: command.input.Metadata.rootHash,
        },
      });
      return {};
    }
    throw new Error('unexpected S3 command ' + command.name);
  } };
  const secretsClient = { async send(command) {
    calls.push(command);
    assert.equal(command.name, 'GetSecretValueCommand');
    return { SecretString: JSON.stringify({ token: command.input.SecretId.endsWith(':isolated') ? isolatedToken : token }) };
  } };
  return {
    calls, archives, archiveKey,
    run: createWitnessHandler({ ddbClient, docClient, s3Client, secretsClient, commands: cmd, env: { ...env, ...(isolatedTokenEnabled ? { DII_ISOLATED_AUDIT_WITNESS_TOKEN_SECRET_ARN: env.DII_AUDIT_WITNESS_TOKEN_SECRET_ARN + ':isolated' } : {}), DII_AUDIT_PUBLIC_KEYS_JSON: JSON.stringify([{ keyId: 'dii-audit-test-key', publicJwk }, ...additionalPublicKeys]) } }),
  };
}
async function body(response) { return JSON.parse(response.body); }

test('accepts the independently provisioned isolated authority token without replacing the existing token', async () => {
  const f = fixture({ isolatedTokenEnabled: true });
  assert.equal((await f.run(event('read', {}, 'Bearer ' + isolatedToken))).statusCode, 200);
  assert.equal((await f.run(event('read', {}, 'Bearer ' + token))).statusCode, 200);
  assert.equal((await f.run(event('read', {}, 'Bearer ' + 'x'.repeat(64)))).statusCode, 401);
});

test('health reports ready only when DynamoDB and the locked archive bucket are reachable', async () => {
  const f = fixture();
  const response = await f.run(event('health'));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    status: 'ready', tenantId, atomicCompareAndSet: true, tenantIsolation: true, durable: true, immutableArchive: true, encryptedArchive: true, pointInTimeRecovery: true, encryptedTable: true, archiveConsistent: true,
  });
});

test('advances a signed bootstrap checkpoint with CAS-before-archive ordering', async () => {
  const f = fixture();
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: checkpoint(),
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: 1, rootHash: 'a'.repeat(64),
  });
  const names = f.calls.map(x => x.name);
  assert.ok(names.indexOf('UpdateCommand') < names.indexOf('PutObjectCommand'));
  const archive = f.calls.find(x => x.name === 'PutObjectCommand').input;
  assert.equal(archive.ObjectLockMode, 'COMPLIANCE');
  assert.equal(archive.ServerSideEncryption, 'aws:kms');
});

test('rejects an invalid checkpoint signature before archiving or advancing', async () => {
  const f = fixture();
  const bad = { ...checkpoint(), signature: 'A'.repeat(86) };
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: bad,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
  assert.equal(f.calls.some(x => x.name === 'PutObjectCommand'), false);
  assert.equal(f.calls.some(x => x.name === 'UpdateCommand'), false);
});

test('conditional checkpoint race returns advanced false without overwriting the witness', async () => {
  const f = fixture({ conditionalFailure: true });
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: checkpoint(),
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
});

test('rejects unauthorized callers and cross-tenant checkpoints', async () => {
  const f = fixture();
  const unauthorized = await f.run(event('read', {}, 'Bearer wrong'));
  assert.equal(unauthorized.statusCode, 401);
  const crossTenant = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null,
    consistencyPath: [], checkpoint: checkpoint({ tenantId: 'another-tenant' }),
  }));
  assert.equal(crossTenant.statusCode, 200);
  assert.deepEqual((await body(crossTenant)).result, { advanced: false });
});

test('AWS witness template is isolated, encrypted, and immutable by retention policy', () => {
  assert.match(template, /AuditCheckpointTableName:/);
  assert.match(template, /AuditCheckpointArchiveBucketName:/);
  assert.match(template, /AuditArchiveKmsKeyArn:/);
  assert.match(template, /AuditWitnessTokenSecretArn:/);
  assert.match(template, /365-day COMPLIANCE default retention/);
  assert.match(template, /point-in-time recovery enabled/);
  assert.match(template, /KMS encryption/);
  assert.match(template, /Runtime: nodejs24.x/);
  assert.match(template, /metadusk-dii-audit-witness-v3/);
  assert.doesNotMatch(template, /metadusk-identity-vpc|metadusk-identity-worker/);
});

test('read fails closed when DynamoDB has advanced but its immutable archive is missing', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing, omitInitialArchive: true });
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
  assert.deepEqual(await body(response), { ok: false, error: 'witness_unavailable' });
});

test('read fails closed when immutable archive bytes do not contain the signed checkpoint', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing });
  f.archives.get(f.archiveKey(existing)).Body = Buffer.from(JSON.stringify({
    version: 1, tenantId, checkpoint: { ...existing, rootHash: 'f'.repeat(64) },
    archivedAt: new Date().toISOString(),
  }));
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
  assert.deepEqual(await body(response), { ok: false, error: 'witness_unavailable' });
});

test('read rejects an oversized streamed immutable archive before accepting it', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing });
  f.archives.get(f.archiveKey(existing)).Body = Buffer.alloc(65537, 0x20);
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
  assert.deepEqual(await body(response), { ok: false, error: 'witness_unavailable' });
});

test('read rejects invalid UTF-8 in an immutable archive payload', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing });
  f.archives.get(f.archiveKey(existing)).Body = Buffer.from([0xc3, 0x28]);
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
  assert.deepEqual(await body(response), { ok: false, error: 'witness_unavailable' });
});

test('read returns the current checkpoint without inventing one', async () => {
  const f = fixture();
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 200);
  assert.deepEqual(await body(response), { ok: true, result: null });
});

test('AWS API is an explicit DII-only HTTP API stage and references durable resources without recreating them', () => {
  assert.match(template, /WitnessApi:/);
  assert.match(template, /ApiId: !Ref WitnessApi/);
  assert.match(template, /StageName: prod/);
  assert.match(template, /AuditRetentionDays:/);
  for (const resource of ['AuditArchiveKey', 'AuditCheckpointTable', 'AuditCheckpointArchive', 'AuditWitnessToken']) {
    assert.doesNotMatch(template, new RegExp('^  ' + resource + ':', 'm'));
  }
  assert.match(template, /AuditWitnessRole:/);
  assert.match(template, /AuditWitnessFunction:/);
});

test('rejects a checkpoint fork or malformed consistency path before archive write', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing });
  const next = checkpoint({ treeSize: 2, rootHash: 'b'.repeat(64) });
  const response = await f.run(event('advance', {
    expectedTreeSize: 1,
    expectedRootHash: existing.rootHash,
    consistencyPath: ['not-a-merkle-hash'],
    checkpoint: next,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
  assert.equal(f.calls.some(x => x.name === 'PutObjectCommand'), false);
  assert.equal(f.calls.some(x => x.name === 'UpdateCommand'), false);
});

test('treats an already witnessed identical checkpoint as an idempotent success', async () => {
  const existing = checkpoint();
  const f = fixture({ existingCheckpoint: existing });
  const response = await f.run(event('advance', {
    expectedTreeSize: 1,
    expectedRootHash: existing.rootHash,
    consistencyPath: [],
    checkpoint: existing,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: existing.treeSize, rootHash: existing.rootHash,
  });
  assert.equal(f.calls.some(x => x.name === 'PutObjectCommand'), false);
});


test('recovers an identical checkpoint after a competing DynamoDB CAS winner and repairs its archive', async () => {
  const candidate = checkpoint();
  const f = fixture({ conditionalFailure: true, conditionalWinnerCheckpoint: candidate });
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: candidate,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: candidate.treeSize, rootHash: candidate.rootHash,
  });
  assert.equal(f.calls.filter(command => command.name === 'UpdateCommand').length, 1);
  assert.equal(f.calls.filter(command => command.name === 'PutObjectCommand').length, 1);
});

test('accepts a valid append-only extension from the independently witnessed root', async () => {
  const issuedAt = Math.floor(Date.now() / 1000);
  const firstLeaf = merkleLeaf('receipt-one', 1, '1'.repeat(64), issuedAt);
  const secondLeaf = merkleLeaf('receipt-two', 2, '2'.repeat(64), issuedAt);
  const old = checkpoint({ treeSize: 1, rootHash: firstLeaf.toString('hex') });
  const next = checkpoint({
    treeSize: 2,
    rootHash: merkleNode(firstLeaf, secondLeaf).toString('hex'),
  });
  const f = fixture({ existingCheckpoint: old });
  const response = await f.run(event('advance', {
    expectedTreeSize: 1,
    expectedRootHash: old.rootHash,
    consistencyPath: [secondLeaf.toString('hex')],
    checkpoint: next,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: 2, rootHash: next.rootHash,
  });
  assert.ok(f.calls.some(x => x.name === 'PutObjectCommand'));
  assert.ok(f.calls.some(x => x.name === 'UpdateCommand'));
});

test('accepts JWS signatures from the dedicated DII signer', async () => {
  const f = fixture();
  const signed = checkpoint({}, 'jws');
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null,
    consistencyPath: [], checkpoint: signed,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: 1, rootHash: signed.rootHash,
  });
});

test('dispatches correctly behind a named API Gateway stage', async () => {
  const f = fixture();
  const response = await f.run(event('read', {}, 'Bearer ' + token, 'prod'));
  assert.equal(response.statusCode, 200);
  assert.deepEqual(await body(response), { ok: true, result: null });
});

test('accepts a checkpoint signed by the next pinned DII key during key rotation', async () => {
  const nextPair = generateKeyPairSync('ed25519');
  const oldCheckpoint = checkpoint();
  const sibling = Buffer.from('b'.repeat(64), 'hex');
  const oldRoot = Buffer.from(oldCheckpoint.rootHash, 'hex');
  const newRoot = createHash('sha256').update(Buffer.from([1])).update(oldRoot).update(sibling).digest('hex');
  const nextCheckpoint = checkpoint({
    keyId: 'dii-audit-next-key', treeSize: 2, rootHash: newRoot,
  }, 'raw', nextPair);
  const f = fixture({
    existingCheckpoint: oldCheckpoint,
    additionalPublicKeys: [{ keyId: 'dii-audit-next-key', publicJwk: nextPair.publicKey.export({ format: 'jwk' }) }],
  });
  const response = await f.run(event('advance', {
    expectedTreeSize: 1, expectedRootHash: oldCheckpoint.rootHash,
    checkpoint: nextCheckpoint, consistencyPath: [sibling.toString('hex')],
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, {
    advanced: true, treeSize: 2, rootHash: newRoot,
  });
});

test('detects DynamoDB rollback against a newer immutable S3 checkpoint', async () => {
  const old = checkpoint();
  const newer = checkpoint({ treeSize: 2, rootHash: 'b'.repeat(64) });
  const f = fixture({ existingCheckpoint: old, archivedCheckpoints: [newer] });
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
});

test('fails closed when immutable archive contains same-size checkpoint forks', async () => {
  const first = checkpoint();
  const fork = checkpoint({ rootHash: 'c'.repeat(64) });
  const f = fixture({ existingCheckpoint: first, archivedCheckpoints: [fork] });
  const response = await f.run(event('read'));
  assert.equal(response.statusCode, 503);
});


test('rejects non-POST methods, unknown operations, and malformed or oversized request bodies', async () => {
  const f = fixture();
  const method = await f.run({ ...event('read'), requestContext: { http: { method: 'GET' } } });
  assert.equal(method.statusCode, 404);
  const unknown = await f.run(event('debug'));
  assert.equal(unknown.statusCode, 404);
  const malformed = await f.run({ ...event('read'), body: '{not-json' });
  assert.equal(malformed.statusCode, 400);
  const oversized = await f.run({ ...event('read'), body: JSON.stringify({ tenantId, padding: 'x'.repeat(70_000) }) });
  assert.equal(oversized.statusCode, 400);
});

test('rejects non-canonical and private Ed25519 verification key material', async () => {
  const privateJwk = keyPair.privateKey.export({ format: 'jwk' });
  const f = fixture({ additionalPublicKeys: [{ keyId: 'dii-audit-private-key', publicJwk: privateJwk }] });
  const candidate = checkpoint({ keyId: 'dii-audit-private-key' });
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: candidate,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
  assert.equal(f.calls.some(x => x.name === 'UpdateCommand'), false);
  assert.equal(f.calls.some(x => x.name === 'PutObjectCommand'), false);
});

test('rejects future-dated signed checkpoints before any durable write', async () => {
  const f = fixture();
  const candidate = checkpoint({ issuedAt: Math.floor(Date.now() / 1000) + 31 });
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: candidate,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
  assert.equal(f.calls.some(x => x.name === 'UpdateCommand'), false);
  assert.equal(f.calls.some(x => x.name === 'PutObjectCommand'), false);
});


test('health fails closed when retention, versioning, encryption, or point-in-time recovery is weakened', async () => {
  const cases = [
    { name: 'Object Lock disabled', healthOverrides: { objectLockConfiguration: { ObjectLockConfiguration: { ObjectLockEnabled: 'Disabled' } } } },
    { name: 'governance retention substituted', healthOverrides: { objectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 365 } } } } },
    { name: 'retention period shortened', healthOverrides: { objectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: 30 } } } } },
    { name: 'bucket versioning suspended', healthOverrides: { versioningStatus: 'Suspended' } },
    { name: 'archive encryption key mismatch', healthOverrides: { encryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'aws:kms', KMSMasterKeyID: 'arn:aws:kms:eu-north-1:000000000000:key/wrong' } }] } } },
    { name: 'archive encryption downgraded', healthOverrides: { encryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] } } },
    { name: 'DynamoDB point-in-time recovery disabled', healthOverrides: { pointInTimeRecoveryStatus: 'DISABLED' } },
    { name: 'DynamoDB table encryption disabled', healthOverrides: { table: { SSEDescription: { Status: 'DISABLED' } } } },
  ];
  for (const scenario of cases) {
    const f = fixture(scenario);
    const response = await f.run(event('health'));
    assert.equal(response.statusCode, 200, scenario.name);
    const result = (await body(response)).result;
    assert.equal(result.status, 'degraded', scenario.name);
    assert.equal(result.durable, false, scenario.name);
  }
});

test('health fails closed when an existing archive object has expired or lacks COMPLIANCE retention', async () => {
  const existing = checkpoint();
  for (const archiveObjectOverrides of [
    { ObjectLockRetainUntilDate: new Date(Date.now() - 1000) },
    { ObjectLockMode: 'GOVERNANCE' },
    { Metadata: { tenant: tenantId, treesize: String(existing.treeSize), roothash: 'f'.repeat(64) } },
  ]) {
    const f = fixture({ existingCheckpoint: existing, archiveObjectOverrides });
    const response = await f.run(event('health'));
    const result = (await body(response)).result;
    assert.equal(result.status, 'degraded');
    assert.equal(result.archiveConsistent, false);
    assert.equal(result.durable, false);
  }
});


test('a competing CAS winner with a different checkpoint is never overwritten or archived', async () => {
  const winner = checkpoint({ rootHash: 'c'.repeat(64) });
  const losingCandidate = checkpoint({ rootHash: 'b'.repeat(64) });
  const f = fixture({ conditionalFailure: true, conditionalWinnerCheckpoint: winner });
  const response = await f.run(event('advance', {
    expectedTreeSize: 0, expectedRootHash: null, consistencyPath: [], checkpoint: losingCandidate,
  }));
  assert.equal(response.statusCode, 200);
  assert.deepEqual((await body(response)).result, { advanced: false });
  assert.equal(f.calls.filter(command => command.name === 'UpdateCommand').length, 1);
  assert.equal(f.calls.some(command => command.name === 'PutObjectCommand'), false);
  assert.equal(f.archives.has(f.archiveKey(losingCandidate)), false);
});
