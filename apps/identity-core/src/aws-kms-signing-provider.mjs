import { createHash, createHmac, createPublicKey } from 'node:crypto';
import { createAwsWorkloadOidc } from './aws-workload-oidc.mjs';
import { createAwsWebIdentityCredentialProvider } from './aws-web-identity-credentials.mjs';

export const AWS_KMS_ED25519_PROVIDER_CONTRACT_VERSION = '1.0.0';
const sha256 = value => createHash('sha256').update(value).digest('hex');
const hmac = (key, value, encoding) => createHmac('sha256', key).update(value).digest(encoding);
const required = (value, name) => {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
};
function toJwk(spki) {
  const key = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
  const jwk = key.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') throw new Error('Configured AWS KMS key is not Ed25519.');
  return Object.freeze({ kty: 'OKP', crv: 'Ed25519', x: jwk.x, use: 'sig', alg: 'EdDSA' });
}
function credentialShape(value) {
  if (!value || typeof value.AccessKeyId !== 'string' || typeof value.SecretAccessKey !== 'string') {
    throw new Error('AWS workload credentials are unavailable.');
  }
  return { accessKeyId: value.AccessKeyId, secretAccessKey: value.SecretAccessKey,
    sessionToken: typeof value.Token === 'string' ? value.Token : undefined,
    expiration: value.Expiration ? Date.parse(value.Expiration) : Date.now() + 300000 };
}
async function loadAwsCredentials(env, fetchImpl) {
  if (env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    if (!env.AWS_SESSION_TOKEN && env.IDENTITY_KMS_ALLOW_STATIC_CREDENTIALS !== 'true') {
      throw new Error('Long-lived AWS access keys are disabled; use temporary workload credentials.');
    }
    return { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
      sessionToken: env.AWS_SESSION_TOKEN, expiration: Date.now() + 300000 };
  }
  const fullUri = env.AWS_CONTAINER_CREDENTIALS_FULL_URI;
  const relativeUri = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
  if (fullUri || relativeUri) {
    const url = fullUri ? new URL(fullUri) : new URL('http://169.254.170.2' + relativeUri);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['169.254.170.2','127.0.0.1','localhost'].includes(url.hostname))) {
      throw new Error('AWS container credential URI is not an approved local or HTTPS endpoint.');
    }
    const headers = {};
    let token = env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
    if (!token && env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE) {
      const { readFile } = await import('node:fs/promises');
      token = (await readFile(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, 'utf8')).trim();
    }
    if (token) headers.authorization = token;
    const response = await fetchImpl(url, { headers, signal: AbortSignal.timeout(3000), redirect: 'error' });
    if (!response.ok) throw new Error('AWS container credentials are unavailable.');
    return credentialShape(await response.json());
  }
  if (env.AWS_EC2_METADATA_DISABLED === 'true') throw new Error('AWS workload credentials are unavailable.');
  const base = 'http://169.254.169.254/latest';
  const tokenResponse = await fetchImpl(base + '/api/token', {
    method: 'PUT', headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' },
    signal: AbortSignal.timeout(1500), redirect: 'error',
  });
  if (!tokenResponse.ok) throw new Error('AWS instance metadata credentials are unavailable.');
  const token = await tokenResponse.text();
  const headers = { 'X-aws-ec2-metadata-token': token };
  const roleResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/', { headers, signal: AbortSignal.timeout(1500), redirect: 'error' });
  if (!roleResponse.ok) throw new Error('AWS instance role is unavailable.');
  const role = (await roleResponse.text()).trim().split('\n')[0];
  if (!/^[A-Za-z0-9+=,.@_-]{1,256}$/.test(role)) throw new Error('AWS instance role name is invalid.');
  const credentialResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/' + encodeURIComponent(role), { headers, signal: AbortSignal.timeout(1500), redirect: 'error' });
  if (!credentialResponse.ok) throw new Error('AWS instance role credentials are unavailable.');
  return credentialShape(await credentialResponse.json());
}
export function createKmsRestClient({ region, env, fetchImpl }) {
  let cachedCredentials = null;
  const webIdentityRoleArn = env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN || null;
  const webIdentityCredentials = webIdentityRoleArn
    ? createAwsWebIdentityCredentialProvider({
      region,
      roleArn: webIdentityRoleArn,
      oidc: createAwsWorkloadOidc({ env, fetchImpl }),
      fetchImpl,
      stsEndpoint: env.IDENTITY_KMS_STS_PROXY_URL,
    })
    : null;
  const endpointSuffix = region.startsWith('cn-') ? 'amazonaws.com.cn' : 'amazonaws.com';
  const host = env.AWS_USE_DUALSTACK_ENDPOINT === 'true'
    ? 'kms.' + region + '.api.aws'
    : 'kms.' + region + '.' + endpointSuffix;
  const directEndpoint = 'https://' + host + '/';
  const proxyEndpoint = env.IDENTITY_KMS_API_PROXY_URL || null;
  if (proxyEndpoint) {
    const proxyUrl = new URL(proxyEndpoint);
    if (proxyUrl.protocol !== 'http:' || proxyUrl.hostname !== 'dii-db-egress' ||
        proxyUrl.port !== '8443' || proxyUrl.pathname !== '/kms' ||
        proxyUrl.username || proxyUrl.password || proxyUrl.search || proxyUrl.hash) {
      throw new TypeError('DII KMS API proxy must use the fixed internal egress endpoint.');
    }
  }
  const endpoint = proxyEndpoint || directEndpoint;
  async function credentials() {
    if (!cachedCredentials || cachedCredentials.expiration - Date.now() < 60000) {
      cachedCredentials = webIdentityCredentials
        ? credentialShape(await webIdentityCredentials())
        : await loadAwsCredentials(env, fetchImpl);
    }
    return cachedCredentials;
  }
  return {
    async send(command) {
      const operation = command.operation, input = command.input ?? {};
      const bodyObject = { ...input };
      if (bodyObject.Message instanceof Uint8Array) bodyObject.Message = Buffer.from(bodyObject.Message).toString('base64');
      const body = JSON.stringify(bodyObject);
      const payloadHash = sha256(body);
      const now = new Date();
      const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
      const dateStamp = amzDate.slice(0, 8);
      const creds = await credentials();
      const target = 'TrentService.' + operation;
      const headers = {
        host,
        'content-type': 'application/x-amz-json-1.1',
        'x-amz-date': amzDate,
        'x-amz-target': target,
        'x-amz-content-sha256': payloadHash,
      };
      if (creds.sessionToken) headers['x-amz-security-token'] = creds.sessionToken;
      const signedHeaders = Object.keys(headers).sort().join(';');
      const canonicalHeaders = Object.keys(headers).sort().map(key => key + ':' + String(headers[key]).trim() + '\n').join('');
      const canonicalRequest = 'POST\n/\n\n' + canonicalHeaders + '\n' + signedHeaders + '\n' + payloadHash;
      const scope = dateStamp + '/' + region + '/kms/aws4_request';
      const stringToSign = 'AWS4-HMAC-SHA256\n' + amzDate + '\n' + scope + '\n' + sha256(canonicalRequest);
      const kDate = hmac('AWS4' + creds.secretAccessKey, dateStamp);
      const kRegion = hmac(kDate, region);
      const kService = hmac(kRegion, 'kms');
      const kSigning = hmac(kService, 'aws4_request');
      const signature = hmac(kSigning, stringToSign, 'hex');
      headers.authorization = 'AWS4-HMAC-SHA256 Credential=' + creds.accessKeyId + '/' + scope +
        ', SignedHeaders=' + signedHeaders + ', Signature=' + signature;
      const requestHeaders = { ...headers };
      if (proxyEndpoint) delete requestHeaders.host;
      const response = await fetchImpl(endpoint, {
        method: 'POST', headers: requestHeaders, body, signal: AbortSignal.timeout(8000), redirect: 'error',
      });
      const resultText = await response.text();
      if (!response.ok) throw new Error('AWS KMS ' + operation + ' request failed with HTTP ' + response.status + '.');
      return resultText ? JSON.parse(resultText) : {};
    },
    destroy() { cachedCredentials = null; },
  };
}

/**
 * AWS KMS Ed25519 signer using native SigV4 and AWS workload credentials.
 * Keys are pre-provisioned and tagged; this adapter never creates or deletes keys.
 */
export async function createAwsKmsSigningKeyProvider({ env = process.env, client, clientFactory, fetchImpl = fetch } = {}) {
  const region = required(env.AWS_REGION ?? env.AWS_DEFAULT_REGION, 'AWS_REGION');
  let activeKeyId = required(env.IDENTITY_KMS_ACTIVE_KEY_ID, 'IDENTITY_KMS_ACTIVE_KEY_ID');
  const nextKeyId = env.IDENTITY_KMS_NEXT_KEY_ID || null;
  const tenantId = required(env.IDENTITY_KMS_TENANT_ID ?? env.IDENTITY_CUSTOMER_TENANT_ID, 'IDENTITY_KMS_TENANT_ID');
  const keyNamespace = required(env.IDENTITY_KMS_KEY_NAMESPACE, 'IDENTITY_KMS_KEY_NAMESPACE');
  const configured = required(env.IDENTITY_KMS_VERIFY_KEY_IDS ?? activeKeyId, 'IDENTITY_KMS_VERIFY_KEY_IDS')
    .split(',').map(value => value.trim()).filter(Boolean);
  if (configured.length > 12 || !configured.includes(activeKeyId) || new Set(configured).size !== configured.length) {
    throw new TypeError('IDENTITY_KMS_VERIFY_KEY_IDS must contain the active key and at most 12 unique key IDs.');
  }
  if (!client) client = typeof clientFactory === 'function'
    ? await clientFactory({ region })
    : createKmsRestClient({ region, env, fetchImpl });
  if (!client || typeof client.send !== 'function') throw new TypeError('AWS KMS client must implement send().');
  const send = (operation, input) => client.send({ operation, input });
  const records = [];
  for (const keyId of configured) {
    const [description, publicKey, tagResponse] = await Promise.all([
      send('DescribeKey', { KeyId: keyId }),
      send('GetPublicKey', { KeyId: keyId }),
      send('ListResourceTags', { KeyId: keyId }),
    ]);
    const metadata = description?.KeyMetadata;
    if (!metadata || metadata.KeySpec !== 'ECC_NIST_EDWARDS25519' || metadata.KeyUsage !== 'SIGN_VERIFY' ||
        metadata.Enabled !== true || metadata.KeyState !== 'Enabled' || publicKey?.KeySpec !== 'ECC_NIST_EDWARDS25519' ||
        !(publicKey.PublicKey instanceof Uint8Array) && typeof publicKey.PublicKey !== 'string') throw new Error('Configured KMS key is not an enabled Ed25519 signing key.');
    const tags = new Map((tagResponse?.Tags ?? []).map(tag => [tag.TagKey, tag.TagValue]));
    if (tags.get('metadusk:tenant-id') !== tenantId || tags.get('metadusk:key-namespace') !== keyNamespace ||
        tags.get('metadusk:purpose') !== 'identity-signing') throw new Error('Configured KMS key is outside the approved tenant signing namespace.');
    const spki = typeof publicKey.PublicKey === 'string' ? Buffer.from(publicKey.PublicKey, 'base64') : Buffer.from(publicKey.PublicKey);
    records.push(Object.freeze({ kid: keyId, publicJwk: Object.freeze({ ...toJwk(spki), kid: keyId }) }));
  }
  let active = records.find(record => record.kid === activeKeyId);
  if (!active) throw new Error('Active KMS signing key is not in the verification key set.');
  if (nextKeyId && !records.some(record => record.kid === nextKeyId)) throw new Error('Next KMS signing key must be included in the verification key set.');
  let closed = false;
  return Object.freeze({
    contractVersion: AWS_KMS_ED25519_PROVIDER_CONTRACT_VERSION,
    getActiveKey() { if (closed) throw new Error('KMS signer is closed.'); return active; },
    getPublicKeys() { if (closed) throw new Error('KMS signer is closed.'); return records; },
    async sign({ kid, signingInput }) {
      if (closed || kid !== activeKeyId || typeof signingInput !== 'string' ||
          !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(signingInput) ||
          Buffer.byteLength(signingInput, 'utf8') > 4096) throw new Error('KMS signing request is invalid.');
      const result = await send('Sign', { KeyId: activeKeyId, Message: Buffer.from(signingInput, 'utf8'),
        MessageType: 'RAW', SigningAlgorithm: 'ED25519_SHA_512' });
      const signature = typeof result?.Signature === 'string' ? Buffer.from(result.Signature, 'base64')
        : result?.Signature instanceof Uint8Array ? Buffer.from(result.Signature) : null;
      if (!signature || signature.byteLength !== 64) throw new Error('AWS KMS returned an invalid Ed25519 signature.');
      return signature.toString('base64url');
    },
    async rotate() {
      if (closed || !nextKeyId || nextKeyId === activeKeyId) throw new Error('A pre-provisioned next KMS key is required for rotation.');
      const next = records.find(record => record.kid === nextKeyId);
      if (!next) throw new Error('Next KMS key is not in the approved verification set.');
      const result = await send('DescribeKey', { KeyId: nextKeyId });
      if (result?.KeyMetadata?.Enabled !== true || result?.KeyMetadata?.KeyState !== 'Enabled') throw new Error('Next KMS key is not enabled.');
      activeKeyId = nextKeyId;
      active = next;
      return next;
    },
    async healthCheck() {
      if (closed) return false;
      const result = await send('DescribeKey', { KeyId: activeKeyId });
      return result?.KeyMetadata?.Enabled === true && result?.KeyMetadata?.KeyState === 'Enabled';
    },
    async close() { if (closed) return; closed = true; if (typeof client.destroy === 'function') client.destroy(); },
  });
}

export const createSigningKeyProvider = createAwsKmsSigningKeyProvider;
