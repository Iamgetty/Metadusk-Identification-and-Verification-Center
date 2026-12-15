import { createPublicKey, verify as verifySignature, timingSafeEqual } from 'node:crypto';

const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH = /^[a-f0-9]{64}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const MAX_BODY = 65536;
let cachedToken = null;
let cachedTokenAt = 0;
let runtime = null;

const response = (statusCode, body) => ({
  statusCode,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
    'x-content-type-options': 'nosniff' },
  body: JSON.stringify(body),
});
const validObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const b64url = value => Buffer.from(value, 'base64url');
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

function validateCheckpoint(checkpoint, tenantId, publicKeys) {
  if (!validObject(checkpoint) || checkpoint.version !== 1 ||
      checkpoint.tenantId !== tenantId || !Number.isSafeInteger(checkpoint.treeSize) ||
      checkpoint.treeSize < 1 || !HASH.test(checkpoint.rootHash ?? '') ||
      !Number.isSafeInteger(checkpoint.issuedAt) || checkpoint.issuedAt < 1 ||
      checkpoint.issuedAt > Math.floor(Date.now() / 1000) + 30 ||
      typeof checkpoint.keyId !== 'string' || checkpoint.keyId.length < 1 ||
      checkpoint.keyId.length > 128 || !SIGNATURE.test(checkpoint.signature ?? '')) return false;
  const jwk = publicKeys.get(checkpoint.keyId);
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' ||
      typeof jwk.x !== 'string' || b64url(jwk.x).length !== 32) return false;
  const payload = JSON.stringify([
    checkpoint.version, checkpoint.keyId, checkpoint.tenantId,
    checkpoint.treeSize, checkpoint.rootHash, checkpoint.issuedAt,
  ]);
  try {
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    return verifySignature(null, Buffer.from(payload, 'utf8'), key, b64url(checkpoint.signature));
  } catch { return false; }
}

function publicKeyMap(raw) {
  let values;
  try { values = JSON.parse(raw ?? 'null'); } catch { values = null; }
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

export function createWitnessHandler({ docClient, s3Client, secretsClient, commands, env }) {
  if (!docClient || !s3Client || !secretsClient || !commands || !env) {
    throw new TypeError('DII audit witness dependencies are required.');
  }
  const publicKeys = publicKeyMap(env.DII_AUDIT_PUBLIC_KEYS_JSON);
  const retentionDays = Number(env.DII_AUDIT_RETENTION_DAYS);
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    throw new TypeError('DII_AUDIT_RETENTION_DAYS must be between 1 and 3650.');
  }

  async function token() {
    if (cachedToken && Date.now() - cachedTokenAt < 60_000) return cachedToken;
    const secret = await secretsClient.send(new commands.GetSecretValueCommand({
      SecretId: env.DII_AUDIT_WITNESS_TOKEN_SECRET_ARN,
    }));
    let value = secret.SecretString;
    try {
      const parsed = JSON.parse(value);
      if (typeof parsed?.token === 'string') value = parsed.token;
    } catch {}
    if (typeof value !== 'string' || value.length < 32 || value.length > 4096) {
      throw new Error('DII audit witness service token is not configured.');
    }
    cachedToken = value;
    cachedTokenAt = Date.now();
    return value;
  }

  async function authorized(event) {
    const headers = event.headers ?? {};
    const supplied = headers.authorization ?? headers.Authorization ?? '';
    return safeEqual(supplied, 'Bearer ' + await token());
  }

  async function read(tenantId) {
    const result = await docClient.send(new commands.GetCommand({
      TableName: env.DII_AUDIT_WITNESS_TABLE,
      Key: { tenantId },
      ConsistentRead: true,
    }));
    return result.Item?.checkpoint ?? null;
  }

  async function health(tenantId) {
    const [table, bucket] = await Promise.all([
      docClient.send(new commands.DescribeTableCommand({ TableName: env.DII_AUDIT_WITNESS_TABLE })),
      s3Client.send(new commands.HeadBucketCommand({ Bucket: env.DII_AUDIT_ARCHIVE_BUCKET })),
    ]);
    return {
      status: table.Table?.TableStatus === 'ACTIVE' && bucket.$metadata?.httpStatusCode === 200 ? 'ready' : 'degraded',
      tenantId,
      atomicCompareAndSet: true,
      tenantIsolation: true,
      durable: true,
    };
  }

  async function advance(input) {
    const { tenantId, expectedTreeSize, expectedRootHash, checkpoint } = input;
    if (!Number.isSafeInteger(expectedTreeSize) || expectedTreeSize < 0 ||
        (expectedRootHash !== null && !HASH.test(expectedRootHash)) ||
        !validateCheckpoint(checkpoint, tenantId, publicKeys) ||
        checkpoint.treeSize < expectedTreeSize ||
        (expectedTreeSize === 0 && (expectedRootHash !== null || checkpoint.treeSize !== 1)) ||
        (expectedTreeSize > 0 && checkpoint.treeSize === expectedTreeSize && checkpoint.rootHash !== expectedRootHash)) {
      return { advanced: false };
    }

    const archiveKey = `checkpoints/${tenantId}/${String(checkpoint.treeSize).padStart(16, '0')}-${checkpoint.rootHash}.json`;
    const archiveBody = JSON.stringify({
      version: 1,
      tenantId,
      checkpoint,
      archivedAt: now().toISOString(),
    });
    const retainUntil = new Date(Date.now() + retentionDays * 86400_000);
    // Archive first. If the DynamoDB CAS loses a race, this immutable object is
    // an unreferenced archive record, not an authoritative checkpoint.
    await s3Client.send(new commands.PutObjectCommand({
      Bucket: env.DII_AUDIT_ARCHIVE_BUCKET,
      Key: archiveKey,
      Body: archiveBody,
      ContentType: 'application/json',
      ServerSideEncryption: 'aws:kms',
      SSEKMSKeyId: env.DII_AUDIT_ARCHIVE_KMS_KEY_ARN,
      ObjectLockMode: 'COMPLIANCE',
      ObjectLockRetainUntilDate: retainUntil,
      Metadata: { tenant: tenantId, treeSize: String(checkpoint.treeSize), rootHash: checkpoint.rootHash },
    }));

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
      return { advanced: true, treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash };
    } catch (error) {
      if (error?.name === 'ConditionalCheckFailedException') return { advanced: false };
      throw error;
    }
  }

  return async event => {
    if (!await authorized(event)) return response(401, { ok: false, error: 'unauthorized' });
    const method = event.requestContext?.http?.method ?? event.httpMethod ?? '';
    const path = event.rawPath ?? event.path ?? '';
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
  const [ddb, s3, secrets] = await Promise.all([
    import('@aws-sdk/client-dynamodb'),
    import('@aws-sdk/lib-dynamodb'),
    import('@aws-sdk/client-s3'),
    import('@aws-sdk/client-secrets-manager'),
  ]);
  const [ddbSdk, libSdk, s3Sdk, secretsSdk] = await Promise.all([
    Promise.resolve(ddb), Promise.resolve(s3), Promise.resolve(secrets),
  ]);
  const region = env.AWS_REGION;
  const docClient = libSdk.DynamoDBDocumentClient.from(new ddbSdk.DynamoDBClient({ region }));
  const s3Client = new s3Sdk.S3Client({ region });
  const secretsClient = new secretsSdk.SecretsManagerClient({ region });
  runtime = createWitnessHandler({
    docClient, s3Client, secretsClient,
    commands: {
      GetCommand: libSdk.GetCommand,
      UpdateCommand: libSdk.UpdateCommand,
      DescribeTableCommand: ddbSdk.DescribeTableCommand,
      HeadBucketCommand: s3Sdk.HeadBucketCommand,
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
