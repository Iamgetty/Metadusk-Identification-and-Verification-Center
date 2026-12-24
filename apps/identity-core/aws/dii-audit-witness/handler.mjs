import { createHash, createPublicKey, verify as verifySignature, timingSafeEqual } from 'node:crypto';

const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH = /^[a-f0-9]{64}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const MAX_BODY = 65536;
let runtime = null;

const response = (statusCode, body) => ({
  statusCode,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
    'x-content-type-options': 'nosniff' },
  body: JSON.stringify(body),
});
const validObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const b64url = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.toString('base64url') === value ? bytes : null;
};
const now = () => new Date();

function safeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left, 'utf8'), b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) {
    const padded = Buffer.alloc(Math.max(a.length, b.length));
    const other = Buffer.alloc(Math.max(a.length, b.length));
    a.copy(padded); b.copy(other);
    timingSafeEqual(padded, other);
    padded.fill(0); other.fill(0); a.fill(0); b.fill(0);
    return false;
  }
  const valid = timingSafeEqual(a, b);
  a.fill(0); b.fill(0);
  return valid;
}

function parseBody(event) {
  if (typeof event.body !== 'string' || event.body.length > MAX_BODY * 1.4) return null;
  let raw;
  try { raw = event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body; }
  catch { return null; }
  if (Buffer.byteLength(raw, 'utf8') > MAX_BODY) return null;
  try {
    const value = JSON.parse(raw);
    return validObject(value) ? value : null;
  } catch { return null; }
}

function checkpointArchiveKey(tenantId, checkpoint) {
  return `checkpoints/${tenantId}/${String(checkpoint.treeSize).padStart(16, '0')}-${checkpoint.rootHash}.json`;
}

function validateCheckpoint(checkpoint, tenantId, publicKeys) {
  if (!validObject(checkpoint) || checkpoint.version !== 1 ||
      checkpoint.tenantId !== tenantId || !Number.isSafeInteger(checkpoint.treeSize) ||
      checkpoint.treeSize < 1 || !HASH.test(checkpoint.rootHash ?? '') ||
      !Number.isSafeInteger(checkpoint.issuedAt) || checkpoint.issuedAt < 1 ||
      checkpoint.issuedAt > Math.floor(Date.now() / 1000) + 30 ||
      typeof checkpoint.keyId !== 'string' || checkpoint.keyId.length < 1 ||
      checkpoint.keyId.length > 128 || !SIGNATURE.test(checkpoint.signature ?? '')) return false;
  const jwk = publicKeys.get(checkpoint.keyId);
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
      Object.keys(jwk).some(key => !['kty', 'crv', 'x', 'use', 'alg', 'kid'].includes(key)) ||
      jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'EdDSA') ||
      typeof jwk.x !== 'string' || b64url(jwk.x)?.length !== 32) return false;
  const payload = JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]);
  const header = Buffer.from(JSON.stringify({
    alg: 'EdDSA', typ: 'JWT', kid: checkpoint.keyId,
  })).toString('base64url');
  const claims = Buffer.from(JSON.stringify({
    version: checkpoint.version, keyId: checkpoint.keyId, tenantId: checkpoint.tenantId,
    treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash, issuedAt: checkpoint.issuedAt,
  })).toString('base64url');
  try {
    const signature = b64url(checkpoint.signature);
    if (!signature || signature.length !== 64) return false;
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    return verifySignature(null, Buffer.from(payload, 'utf8'), key, signature) ||
      verifySignature(null, Buffer.from(header + '.' + claims, 'utf8'), key, signature);
  } catch { return false; }
}

function decodeHash(value) {
  return typeof value === 'string' && HASH.test(value) ? Buffer.from(value, 'hex') : null;
}
function hashNode(left, right) {
  return createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
}
function verifyConsistency(oldCheckpoint, newCheckpoint, consistencyPath, publicKeys) {
  if (!validateCheckpoint(oldCheckpoint, oldCheckpoint.tenantId, publicKeys) ||
      !validateCheckpoint(newCheckpoint, oldCheckpoint.tenantId, publicKeys) ||
      newCheckpoint.treeSize < oldCheckpoint.treeSize ||
      !Array.isArray(consistencyPath) || consistencyPath.length > 64) return false;
  const oldRoot = decodeHash(oldCheckpoint.rootHash);
  const newRoot = decodeHash(newCheckpoint.rootHash);
  if (!oldRoot || !newRoot) return false;
  if (oldCheckpoint.treeSize === newCheckpoint.treeSize) {
    const valid = consistencyPath.length === 0 && oldRoot.equals(newRoot);
    oldRoot.fill(0); newRoot.fill(0);
    return valid;
  }
  let first = oldCheckpoint.treeSize - 1;
  let second = newCheckpoint.treeSize - 1;
  while ((first & 1) === 1) { first >>= 1; second >>= 1; }
  let firstRoot, secondRoot, offset = 0;
  if (first === 0) {
    firstRoot = Buffer.from(oldRoot);
    secondRoot = Buffer.from(oldRoot);
  } else {
    if (consistencyPath.length === 0) return false;
    firstRoot = decodeHash(consistencyPath[0]);
    secondRoot = firstRoot ? Buffer.from(firstRoot) : null;
    offset = 1;
    if (!firstRoot || !secondRoot) return false;
  }
  for (; offset < consistencyPath.length; offset += 1) {
    if (second === 0) return false;
    const sibling = decodeHash(consistencyPath[offset]);
    if (!sibling) return false;
    if ((first & 1) === 1 || first === second) {
      firstRoot = hashNode(sibling, firstRoot);
      secondRoot = hashNode(sibling, secondRoot);
      while (first !== 0 && (first & 1) === 0) { first >>= 1; second >>= 1; }
    } else {
      secondRoot = hashNode(secondRoot, sibling);
    }
    first >>= 1; second >>= 1; sibling.fill(0);
  }
  const valid = second === 0 && firstRoot.equals(oldRoot) && secondRoot.equals(newRoot);
  firstRoot.fill(0); secondRoot.fill(0); oldRoot.fill(0); newRoot.fill(0);
  return valid;
}

function publicKeyMap(raw) {
  let values;
  try {
    const encoded = typeof raw === 'string' ? raw.trim() : '';
    const decoded = encoded.startsWith('[')
      ? encoded
      : Buffer.from(encoded, 'base64').toString('utf8');
    values = JSON.parse(decoded);
  } catch { values = null; }
  if (!Array.isArray(values) || values.length === 0 || values.length > 12) {
    throw new Error('DII audit verification key set is not configured.');
  }
  const result = new Map();
  for (const item of values) {
    if (!validObject(item) || typeof item.keyId !== 'string' || !validObject(item.publicJwk) ||
        result.has(item.keyId)) throw new Error('DII audit verification key set is invalid.');
    result.set(item.keyId, item.publicJwk);
  }
  return result;
}

export function createWitnessHandler({ ddbClient, docClient, s3Client, secretsClient, commands, env }) {
  if (!ddbClient || !docClient || !s3Client || !secretsClient || !commands || !env) {
    throw new TypeError('DII audit witness dependencies are required.');
  }
  const publicKeys = publicKeyMap(env.DII_AUDIT_PUBLIC_KEYS_JSON);
  const retentionDays = Number(env.DII_AUDIT_RETENTION_DAYS);
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    throw new TypeError('DII_AUDIT_RETENTION_DAYS must be between 1 and 3650.');
  }

  let cachedTokens = null;
  let cachedTokensAt = 0;

  async function tokens() {
    if (cachedTokens && Date.now() - cachedTokensAt < 60_000) return cachedTokens;
    const secretArns = [env.DII_AUDIT_WITNESS_TOKEN_SECRET_ARN, env.DII_ISOLATED_AUDIT_WITNESS_TOKEN_SECRET_ARN]
      .filter((value, index, values) => typeof value === 'string' && value.length > 0 && values.indexOf(value) === index);
    if (secretArns.length === 0) throw new Error('DII audit witness service token is not configured.');
    const values = await Promise.all(secretArns.map(async SecretId => {
      const secret = await secretsClient.send(new commands.GetSecretValueCommand({ SecretId }));
      let value = secret.SecretString;
      try {
        const parsed = JSON.parse(value);
        if (typeof parsed?.token === 'string') value = parsed.token;
      } catch {}
      if (typeof value !== 'string' || value.length < 32 || value.length > 4096) {
        throw new Error('DII audit witness service token is not configured.');
      }
      return value;
    }));
    cachedTokens = values;
    cachedTokensAt = Date.now();
    return values;
  }

  async function authorized(event) {
    const headers = event.headers ?? {};
    const supplied = headers.authorization ?? headers.Authorization ?? '';
    if (typeof supplied !== 'string' || supplied.length > 4103) return false;
    const accepted = await tokens();
    let valid = false;
    for (const value of accepted) valid = safeEqual(supplied, 'Bearer ' + value) || valid;
    return valid;
  }

  async function readRaw(tenantId) {
    const result = await docClient.send(new commands.GetCommand({
      TableName: env.DII_AUDIT_WITNESS_TABLE,
      Key: { tenantId },
      ConsistentRead: true,
    }));
    const checkpoint = result.Item?.checkpoint ?? null;
    if (checkpoint !== null && !validateCheckpoint(checkpoint, tenantId, publicKeys)) {
      throw new Error('Stored DII audit witness checkpoint is invalid.');
    }
    return checkpoint;
  }

  async function latestArchivedCheckpoint(tenantId) {
    const prefix = `checkpoints/${tenantId}/`;
    let continuationToken;
    let pages = 0;
    let treeSize = 0;
    const roots = new Set();
    do {
      const page = await s3Client.send(new commands.ListObjectsV2Command({
        Bucket: env.DII_AUDIT_ARCHIVE_BUCKET,
        Prefix: prefix,
        MaxKeys: 1000,
        ...(continuationToken ? { ContinuationToken: continuationToken } : {}),
      }));
      for (const item of page.Contents ?? []) {
        const key = item.Key ?? '';
        if (!key.startsWith(prefix)) throw new Error('DII archive key escaped tenant prefix.');
        const name = key.slice(prefix.length);
        if (name.length !== 86 || name[16] !== '-' || name.slice(81) !== '.json' ||
            !/^[0-9]{16}$/.test(name.slice(0, 16)) || !HASH.test(name.slice(17, 81))) {
          throw new Error('Malformed DII audit archive key.');
        }
        const size = Number(name.slice(0, 16));
        if (!Number.isSafeInteger(size) || size < 1) throw new Error('Malformed DII audit archive size.');
        if (size > treeSize) { treeSize = size; roots.clear(); }
        if (size === treeSize) roots.add(name.slice(17, 81));
      }
      pages += 1;
      if (pages > 100) throw new Error('DII audit archive index exceeds its bounded scan limit.');
      continuationToken = page.IsTruncated ? page.NextContinuationToken : undefined;
      if (page.IsTruncated && !continuationToken) throw new Error('DII audit archive pagination is invalid.');
    } while (continuationToken);
    if (roots.size > 1) throw new Error('DII audit archive contains a checkpoint fork.');
    return treeSize === 0 ? null : { treeSize, rootHash: [...roots][0] };
  }

  async function archiveObjectIsValid(tenantId, checkpoint) {
    try {
      const key = checkpointArchiveKey(tenantId, checkpoint);
      const archived = await s3Client.send(new commands.HeadObjectCommand({
        Bucket: env.DII_AUDIT_ARCHIVE_BUCKET,
        Key: key,
      }));
      const locked = archived.ObjectLockMode === 'COMPLIANCE' &&
        archived.ObjectLockRetainUntilDate instanceof Date &&
        archived.ObjectLockRetainUntilDate.getTime() > Date.now() &&
        archived.Metadata?.tenant === tenantId &&
        archived.Metadata?.treesize === String(checkpoint.treeSize) &&
        archived.Metadata?.roothash === checkpoint.rootHash;
      if (!locked) return false;
      const object = await s3Client.send(new commands.GetObjectCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET, Key: key }));
      if (!object.Body || (Number.isFinite(object.ContentLength) && object.ContentLength > MAX_BODY)) return false;
      let bytes = null;
      if (object.Body && typeof object.Body[Symbol.asyncIterator] === 'function') {
        const chunks = [];
        let total = 0;
        for await (const chunk of object.Body) {
          const part = Buffer.from(chunk);
          total += part.length;
          if (total > MAX_BODY) return false;
          chunks.push(part);
        }
        bytes = Buffer.concat(chunks, total);
      } else if (object.Body && typeof object.Body.transformToByteArray === 'function') {
        bytes = Buffer.from(await object.Body.transformToByteArray());
      } else if (Buffer.isBuffer(object.Body) || object.Body instanceof Uint8Array) {
        bytes = Buffer.from(object.Body);
      }
      if (!bytes || bytes.length === 0 || bytes.length > MAX_BODY) return false;
      let payload;
      try { payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { return false; }
      const archivedCheckpoint = payload?.checkpoint;
      return payload?.version === 1 && payload?.tenantId === tenantId &&
        typeof payload.archivedAt === 'string' && Number.isFinite(Date.parse(payload.archivedAt)) &&
        validateCheckpoint(archivedCheckpoint, tenantId, publicKeys) &&
        ['version', 'keyId', 'tenantId', 'treeSize', 'rootHash', 'issuedAt', 'signature']
          .every(field => archivedCheckpoint[field] === checkpoint[field]);
    } catch (error) {
      if (error?.name === 'NotFound' || error?.name === 'NoSuchKey' ||
          error?.$metadata?.httpStatusCode === 404) return false;
      throw error;
    }
  }

  async function ensureArchive(tenantId, checkpoint) {
    if (await archiveObjectIsValid(tenantId, checkpoint)) return;
    await s3Client.send(new commands.PutObjectCommand({
      Bucket: env.DII_AUDIT_ARCHIVE_BUCKET,
      Key: checkpointArchiveKey(tenantId, checkpoint),
      Body: JSON.stringify({ version: 1, tenantId, checkpoint, archivedAt: now().toISOString() }),
      ContentType: 'application/json',
      ServerSideEncryption: 'aws:kms',
      SSEKMSKeyId: env.DII_AUDIT_ARCHIVE_KMS_KEY_ARN,
      ObjectLockMode: 'COMPLIANCE',
      ObjectLockRetainUntilDate: new Date(Date.now() + retentionDays * 86400_000),
      Metadata: { tenant: tenantId, treeSize: String(checkpoint.treeSize), rootHash: checkpoint.rootHash },
    }));
    if (!await archiveObjectIsValid(tenantId, checkpoint)) {
      throw new Error('DII audit checkpoint archive did not satisfy Object Lock policy.');
    }
  }

  async function read(tenantId) {
    const checkpoint = await readRaw(tenantId);
    const archived = await latestArchivedCheckpoint(tenantId);
    if (checkpoint === null) {
      if (archived !== null) throw new Error('DII audit witness rollback detected: database checkpoint missing.');
      return null;
    }
    if (archived && (archived.treeSize > checkpoint.treeSize ||
        (archived.treeSize === checkpoint.treeSize && archived.rootHash !== checkpoint.rootHash))) {
      throw new Error('DII audit witness rollback or fork detected against immutable archive.');
    }
    if (!archived || archived.treeSize !== checkpoint.treeSize ||
        archived.rootHash !== checkpoint.rootHash ||
        !await archiveObjectIsValid(tenantId, checkpoint)) {
      throw new Error('DII audit witness checkpoint archive is missing, inconsistent, or not immutable.');
    }
    // Reads fail closed until the immutable archive matches the monotonic
    // DynamoDB pointer. A repeated advance request can repair an interrupted write.
    return checkpoint;
  }

  async function health(tenantId) {
    const [table, backups, bucket, lock, versioning, encryption] = await Promise.all([
      ddbClient.send(new commands.DescribeTableCommand({ TableName: env.DII_AUDIT_WITNESS_TABLE })),
      ddbClient.send(new commands.DescribeContinuousBackupsCommand({ TableName: env.DII_AUDIT_WITNESS_TABLE })),
      s3Client.send(new commands.HeadBucketCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET })),
      s3Client.send(new commands.GetObjectLockConfigurationCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET })),
      s3Client.send(new commands.GetBucketVersioningCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET })),
      s3Client.send(new commands.GetBucketEncryptionCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET })),
    ]);
    const immutableArchive = lock.ObjectLockConfiguration?.ObjectLockEnabled === 'Enabled' &&
      lock.ObjectLockConfiguration?.Rule?.DefaultRetention?.Mode === 'COMPLIANCE' &&
      lock.ObjectLockConfiguration?.Rule?.DefaultRetention?.Days === retentionDays &&
      versioning.Status === 'Enabled';
    const encryptedArchive = encryption.ServerSideEncryptionConfiguration?.Rules?.some(rule =>
      rule.ApplyServerSideEncryptionByDefault?.SSEAlgorithm === 'aws:kms' &&
      rule.ApplyServerSideEncryptionByDefault?.KMSMasterKeyID === env.DII_AUDIT_ARCHIVE_KMS_KEY_ARN);
    const pointInTimeRecovery = backups.ContinuousBackupsDescription?.PointInTimeRecoveryDescription?.PointInTimeRecoveryStatus === 'ENABLED';
    const encryptedTable = table.Table?.SSEDescription?.Status === 'ENABLED';
    let archiveConsistent = false;
    try {
      const checkpoint = await readRaw(tenantId);
      const archived = await latestArchivedCheckpoint(tenantId);
      archiveConsistent = checkpoint === null
        ? archived === null
        : Boolean(archived && archived.treeSize === checkpoint.treeSize &&
          archived.rootHash === checkpoint.rootHash && await archiveObjectIsValid(tenantId, checkpoint));
    } catch { archiveConsistent = false; }
    const ready = table.Table?.TableStatus === 'ACTIVE' && bucket.$metadata?.httpStatusCode === 200 &&
      immutableArchive && encryptedArchive && pointInTimeRecovery && encryptedTable && archiveConsistent;
    return {
      status: ready ? 'ready' : 'degraded',
      tenantId,
      atomicCompareAndSet: true,
      tenantIsolation: true,
      durable: ready,
      immutableArchive,
      encryptedArchive,
      pointInTimeRecovery,
      encryptedTable,
      archiveConsistent,
    };
  }

  async function advance(input) {
    const { tenantId, expectedTreeSize, expectedRootHash, checkpoint, consistencyPath } = input;
    if (!Number.isSafeInteger(expectedTreeSize) || expectedTreeSize < 0 ||
        (expectedRootHash !== null && !HASH.test(expectedRootHash)) ||
        !Array.isArray(consistencyPath) || consistencyPath.length > 64 ||
        !validateCheckpoint(checkpoint, tenantId, publicKeys)) return { advanced: false };

    const existing = await readRaw(tenantId);
    const archived = await latestArchivedCheckpoint(tenantId);
    if (existing === null) {
      if (archived !== null || expectedTreeSize !== 0 || expectedRootHash !== null ||
          checkpoint.treeSize !== 1 || consistencyPath.length !== 0) return { advanced: false };
    } else {
      if (archived && (archived.treeSize > existing.treeSize ||
          (archived.treeSize === existing.treeSize && archived.rootHash !== existing.rootHash))) {
        throw new Error('DII audit witness rollback detected.');
      }
      if (existing.treeSize !== expectedTreeSize || existing.rootHash !== expectedRootHash ||
          !verifyConsistency(existing, checkpoint, consistencyPath, publicKeys)) {
        return { advanced: false };
      }
      if (existing.treeSize === checkpoint.treeSize && existing.rootHash === checkpoint.rootHash) {
        await ensureArchive(tenantId, checkpoint);
        return { advanced: true, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash };
      }
    }

    const names = { '#treeSize': 'treeSize', '#rootHash': 'rootHash', '#checkpoint': 'checkpoint', '#updatedAt': 'updatedAt' };
    const values = {
      ':treeSize': checkpoint.treeSize,
      ':rootHash': checkpoint.rootHash,
      ':checkpoint': checkpoint,
      ':updatedAt': now().toISOString(),
    };
    const condition = expectedTreeSize === 0
      ? 'attribute_not_exists(#treeSize)'
      : '#treeSize = :expectedTreeSize AND #rootHash = :expectedRootHash';
    if (expectedTreeSize > 0) {
      values[':expectedTreeSize'] = expectedTreeSize;
      values[':expectedRootHash'] = expectedRootHash;
    }
    try {
      await docClient.send(new commands.UpdateCommand({
        TableName: env.DII_AUDIT_WITNESS_TABLE,
        Key: { tenantId },
        UpdateExpression: 'SET #treeSize = :treeSize, #rootHash = :rootHash, #checkpoint = :checkpoint, #updatedAt = :updatedAt',
        ConditionExpression: condition,
        ExpressionAttributeNames: names,
        ExpressionAttributeValues: values,
      }));
    } catch (error) {
      if (error?.name === 'ConditionalCheckFailedException') {
        const winner = await readRaw(tenantId);
        if (winner?.treeSize === checkpoint.treeSize && winner.rootHash === checkpoint.rootHash) {
          await ensureArchive(tenantId, checkpoint);
          return { advanced: true, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash };
        }
        return { advanced: false };
      }
      throw error;
    }
    // DynamoDB CAS is the authoritative monotonic pointer. If the immutable
    // archive write fails, a repeated advance repairs it; reads and health
    // remain unavailable until the immutable archive matches.
    await ensureArchive(tenantId, checkpoint);
    return { advanced: true, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash };
  }

  return async event => {
    if (!await authorized(event)) return response(401, { ok: false, error: 'unauthorized' });
    const method = event.requestContext?.http?.method ?? event.httpMethod ?? '';
    const rawPath = event.rawPath ?? event.path ?? '';
    const stage = event.requestContext?.stage;
    const path = typeof stage === 'string' && stage !== '$default' &&
      rawPath.startsWith('/' + stage + '/') ? rawPath.slice(stage.length + 1) : rawPath;
    if (method !== 'POST' || !path.startsWith('/v1/dii/audit-witness/')) {
      return response(404, { ok: false, error: 'not_found' });
    }
    const operation = path.slice('/v1/dii/audit-witness/'.length);
    if (!['health', 'read', 'advance'].includes(operation)) {
      return response(404, { ok: false, error: 'not_found' });
    }
    const input = parseBody(event);
    if (!input || typeof input.tenantId !== 'string' || !TENANT.test(input.tenantId)) {
      return response(400, { ok: false, error: 'invalid_request' });
    }
    try {
      let result;
      if (operation === 'health') result = await health(input.tenantId);
      else if (operation === 'read') result = await read(input.tenantId);
      else result = await advance(input);
      return response(200, { ok: true, result });
    } catch {
      return response(503, { ok: false, error: 'witness_unavailable' });
    }
  };
}

async function getRuntime(env) {
  if (runtime) return runtime;
  const [ddbSdk, libSdk, s3Sdk, secretsSdk] = await Promise.all([
    import('@aws-sdk/client-dynamodb'),
    import('@aws-sdk/lib-dynamodb'),
    import('@aws-sdk/client-s3'),
    import('@aws-sdk/client-secrets-manager'),
  ]);
  const region = env.AWS_REGION;
  const ddbClient = new ddbSdk.DynamoDBClient({ region });
  const docClient = libSdk.DynamoDBDocumentClient.from(ddbClient);
  const s3Client = new s3Sdk.S3Client({ region });
  const secretsClient = new secretsSdk.SecretsManagerClient({ region });
  runtime = createWitnessHandler({
    ddbClient, docClient, s3Client, secretsClient,
    commands: {
      GetCommand: libSdk.GetCommand,
      UpdateCommand: libSdk.UpdateCommand,
      DescribeTableCommand: ddbSdk.DescribeTableCommand,
      DescribeContinuousBackupsCommand: ddbSdk.DescribeContinuousBackupsCommand,
      HeadBucketCommand: s3Sdk.HeadBucketCommand,
      HeadObjectCommand: s3Sdk.HeadObjectCommand,
      ListObjectsV2Command: s3Sdk.ListObjectsV2Command,
      GetObjectCommand: s3Sdk.GetObjectCommand,
      GetObjectLockConfigurationCommand: s3Sdk.GetObjectLockConfigurationCommand,
      GetBucketVersioningCommand: s3Sdk.GetBucketVersioningCommand,
      GetBucketEncryptionCommand: s3Sdk.GetBucketEncryptionCommand,
      PutObjectCommand: s3Sdk.PutObjectCommand,
      GetSecretValueCommand: secretsSdk.GetSecretValueCommand,
    },
    env,
  });
  return runtime;
}

export async function handler(event) {
  try {
    const run = await getRuntime(process.env);
    return await run(event);
  } catch {
    return response(503, { ok: false, error: 'witness_unavailable' });
  }
}
