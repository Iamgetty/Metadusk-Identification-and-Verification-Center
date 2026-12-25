import { createExpiringSecretCache } from './secret-cache.mjs';
import { createPublicKey, verify as verifySignature, timingSafeEqual } from 'node:crypto';
import { KMSClient, DescribeKeyCommand, GetPublicKeyCommand, ListResourceTagsCommand, SignCommand } from '@aws-sdk/client-kms';
import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';

const kms = new KMSClient({ region: process.env.AWS_REGION });
const secrets = new SecretsManagerClient({ region: process.env.AWS_REGION });
const keyIds = (process.env.DII_KMS_VERIFY_KEY_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
const activeKeyId = process.env.DII_KMS_ACTIVE_KEY_ID;
const tokenSecretArn = process.env.DII_KMS_SIGNER_TOKEN_SECRET_ARN;
const tenantId = process.env.DII_KMS_TENANT_ID;
const namespace = process.env.DII_KMS_KEY_NAMESPACE;
let keyCache;

const response = (statusCode, body) => ({ statusCode, headers: {
  'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
}, body: JSON.stringify(body) });
const b64url = value => Buffer.from(value).toString('base64url');
function validInput(input, kid) {
  if (typeof input !== 'string' || input.length < 20 || input.length > 32768 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(input)) return false;
  try {
    const [h, p] = input.split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    if (!header || Array.isArray(header) || header.alg !== 'EdDSA' ||
        header.typ !== 'JWT' || header.kid !== kid ||
        Object.keys(header).some(k => !['alg', 'typ', 'kid'].includes(k)) ||
        !claims || typeof claims !== 'object' || Array.isArray(claims) ||
        claims.version !== 1 || claims.keyId !== kid ||
        typeof claims.tenantId !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(claims.tenantId) ||
        !Number.isSafeInteger(claims.issuedAt) || claims.issuedAt < 1) return false;
    const claimNames = Object.keys(claims).sort().join(',');
    if (claimNames === 'digest,issuedAt,keyId,receiptId,tenantId,version') {
      return typeof claims.receiptId === 'string' &&
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(claims.receiptId) &&
        typeof claims.digest === 'string' && /^[a-f0-9]{64}$/.test(claims.digest);
    }
    if (claimNames === 'issuedAt,keyId,rootHash,tenantId,treeSize,version') {
      return Number.isSafeInteger(claims.treeSize) && claims.treeSize >= 1 &&
        typeof claims.rootHash === 'string' && /^[a-f0-9]{64}$/.test(claims.rootHash);
    }
    return false;
  } catch { return false; }
}
const signerTokenCache = createExpiringSecretCache({
  ttlMs: 60_000,
  load: async () => {
    const result = await secrets.send(new GetSecretValueCommand({ SecretId: tokenSecretArn }));
    const parsed = JSON.parse(result.SecretString || '{}');
    if (typeof parsed.token !== 'string' || parsed.token.length < 48 || parsed.token.length > 512) {
      throw new Error('Signer authentication secret is invalid.');
    }
    return parsed.token;
  },
});
async function expectedToken() {
  return signerTokenCache.get();
}

async function authorized(event) {
  const supplied = event.headers?.['x-dii-kms-signer-authorization'] || event.headers?.['X-Dii-Kms-Signer-Authorization'] || '';
  if (typeof supplied !== 'string' || supplied.length < 48 || supplied.length > 512) return false;
  const expected = await expectedToken();
  const a = Buffer.from(supplied), b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
async function loadKeys() {
  if (keyCache) return keyCache;
  if (!activeKeyId || !keyIds.includes(activeKeyId) || keyIds.length > 12 || new Set(keyIds).size !== keyIds.length) {
    throw new Error('DII KMS key configuration is invalid.');
  }
  const records = [];
  for (const keyId of keyIds) {
    const [description, publicResult, tagResult] = await Promise.all([
      kms.send(new DescribeKeyCommand({ KeyId: keyId })),
      kms.send(new GetPublicKeyCommand({ KeyId: keyId })),
      kms.send(new ListResourceTagsCommand({ KeyId: keyId })),
    ]);
    const metadata = description.KeyMetadata;
    if (metadata?.KeySpec !== 'ECC_NIST_EDWARDS25519' || metadata?.KeyUsage !== 'SIGN_VERIFY' ||
        metadata?.Enabled !== true || metadata?.KeyState !== 'Enabled' ||
        publicResult.KeySpec !== 'ECC_NIST_EDWARDS25519') throw new Error('DII signing key is not enabled Ed25519.');
    const tags = new Map((tagResult.Tags || []).map(x => [x.TagKey, x.TagValue]));
    if (tags.get('metadusk:tenant-id') !== tenantId ||
        tags.get('metadusk:key-namespace') !== namespace ||
        tags.get('metadusk:purpose') !== 'identity-signing') throw new Error('DII signing key namespace validation failed.');
    const publicKey = createPublicKey({ key: Buffer.from(publicResult.PublicKey), format: 'der', type: 'spki' });
    const jwk = publicKey.export({ format: 'jwk' });
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') throw new Error('DII KMS public key is not Ed25519.');
    records.push({ kid: keyId, publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x, use: 'sig', alg: 'EdDSA', kid: keyId } });
  }
  keyCache = records;
  return records;
}
export const handler = async event => {
  try {
    if (!await authorized(event)) return response(401, { error: 'unauthorized' });
    const path = event.rawPath || event.path || '';
    const method = event.requestContext?.http?.method || event.httpMethod || 'GET';
    const keys = await loadKeys();
    if (path.endsWith('/keys') && method === 'GET') return response(200, { keys });
    if (path.endsWith('/health') && method === 'GET') {
      // Health validates enabled key metadata, namespace tags and public-key
      // availability only. The separate synthetic qualification /sign call
      // verifies actual KMS signing capability without charging every probe.
      if (!keys.some(k => k.kid === activeKeyId)) return response(503, { error: 'active_signing_key_unavailable' });
      return response(200, { status: 'ready', activeKid: activeKeyId, keyIds: keys.map(k => k.kid), provider: 'aws-kms' });
    }
    if (!path.endsWith('/sign') || method !== 'POST') return response(404, { error: 'not_found' });
    const raw = event.isBase64Encoded ? Buffer.from(event.body || '', 'base64').toString('utf8') : (event.body || '');
    if (Buffer.byteLength(raw) > 40000) return response(413, { error: 'request_too_large' });
    let body;
    try { body = JSON.parse(raw); } catch { return response(400, { error: 'invalid_request' }); }
    if (!body || body.kid !== activeKeyId || !validInput(body.signingInput, activeKeyId)) {
      return response(400, { error: 'invalid_signing_request' });
    }
    const result = await kms.send(new SignCommand({ KeyId: activeKeyId,
      Message: Buffer.from(body.signingInput, 'utf8'), MessageType: 'RAW', SigningAlgorithm: 'ED25519_SHA_512' }));
    if (!result.Signature || result.Signature.length !== 64) return response(503, { error: 'invalid_kms_signature' });
    const active = keys.find(k => k.kid === activeKeyId);
    if (!verifySignature(null, Buffer.from(body.signingInput), createPublicKey({ key: active.publicJwk, format: 'jwk' }), result.Signature)) {
      return response(503, { error: 'signature_verification_failed' });
    }
    return response(200, { kid: activeKeyId, signature: b64url(result.Signature) });
  } catch {
    return response(503, { error: 'signer_unavailable' });
  }
};
