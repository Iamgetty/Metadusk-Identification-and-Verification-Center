import { createHash, createHmac } from 'node:crypto';
import {
  chmodSync, chownSync, mkdirSync, mkdtempSync, readFileSync, renameSync,
  rmSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { createAwsWorkloadOidc } from '../../src/aws-workload-oidc.mjs';
import { createAwsWebIdentityCredentialProvider } from '../../src/aws-web-identity-credentials.mjs';

const SECRET_ID = 'trademate/staging/dii-identity';
const SECRET_READER_ROLE_ARN = 'arn:aws:iam::661406600284:role/MetaduskDIIProductionTradeMateCustomerSecretReaderRole';
const REGION = 'eu-north-1';
const IDENTITY_ENV_FILE = '/etc/metadusk-dii/identity.env';
const CUSTOMER_ENV_FILE = '/etc/metadusk-dii/trademate-customer.env';

function parseEnvFile(content) {
  const values = {};
  for (const raw of String(content).split(/\r?\n/)) {
    const match = raw.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match) continue;
    let value = match[2];
    if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
      value = value.slice(1, -1);
    }
    values[match[1]] = value;
  }
  return values;
}

function required(value, name) {
  if (typeof value !== 'string' || !value.trim()) throw new Error(name + ' is missing.');
  return value.trim();
}

function validateCustomerSecret(secret, accessAudience) {
  if (!secret || typeof secret !== 'object' || Array.isArray(secret)) {
    throw new Error('TradeMate DII customer secret is invalid.');
  }
  if (typeof secret.TRADEMATE_IDENTITY_DATABASE_URL !== 'string' || !secret.TRADEMATE_IDENTITY_DATABASE_URL.trim()) {
    const fields = Object.keys(secret).filter(key => /^[A-Z][A-Z0-9_]{0,127}$/.test(key)).sort();
    throw new Error('TradeMate identity database URL is missing; available secret field names: ' + fields.join(', ') + '.');
  }
  const databaseUrl = secret.TRADEMATE_IDENTITY_DATABASE_URL.trim();
  let parsed;
  try { parsed = new URL(databaseUrl); } catch { throw new Error('TradeMate identity database URL is malformed.'); }
  if (!['postgres:', 'postgresql:'].includes(parsed.protocol) ||
      parsed.username !== 'trademate_identity_login' ||
      parsed.hostname !== 'dii-db-egress' ||
      parsed.port !== '5432' ||
      parsed.pathname !== '/trademate' ||
      parsed.search || parsed.hash ||
      decodeURIComponent(parsed.password).length < 32) {
    throw new Error('TradeMate identity database URL does not match the restricted staging connection contract.');
  }
  if (typeof secret.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY !== 'string' || !secret.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY.trim()) {
    const fields = Object.keys(secret).filter(key => /^[A-Z][A-Z0-9_]{0,127}$/.test(key)).sort();
    throw new Error('TradeMate TOTP encryption key is missing; available secret field names: ' + fields.join(', ') + '.');
  }
  const totpKey = secret.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(totpKey)) throw new Error('TradeMate TOTP encryption key is malformed.');
  const rateLimitHmacKey = typeof secret.TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY === 'string'
    ? secret.TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY.trim() : '';
  const decodedRateLimitKey = Buffer.from(rateLimitHmacKey, 'base64url');
  const validRateLimitKey = /^[A-Za-z0-9_-]{43}$/.test(rateLimitHmacKey) &&
    decodedRateLimitKey.length === 32 &&
    decodedRateLimitKey.toString('base64url') === rateLimitHmacKey;
  decodedRateLimitKey.fill(0);
  if (!validRateLimitKey) {
    throw new Error('TradeMate customer rate-limit HMAC key is missing or malformed.');
  }
  if (!/^[A-Za-z0-9_-]{20,256}$/.test(accessAudience)) throw new Error('Cloudflare Access audience is missing or malformed.');
  return { databaseUrl, totpKey, rateLimitHmacKey, accessAudience };
}

function defaultCredentialProvider({ env, fetchImpl }) {
  const oidc = createAwsWorkloadOidc({ env, fetchImpl, allowRootReadServiceOwnedKey: true });
  return createAwsWebIdentityCredentialProvider({
    region: REGION,
    roleArn: env.TRADEMATE_CUSTOMER_SECRET_READER_ROLE_ARN || SECRET_READER_ROLE_ARN,
    oidc,
    fetchImpl,
    stsEndpoint: env.IDENTITY_KMS_STS_PROXY_URL,
  });
}

export async function defaultReadSecret({
  credentials,
  secretId = SECRET_ID,
  fetchImpl = globalThis.fetch,
  clock = () => new Date(),
}) {
  const sessionToken = credentials?.Token ?? credentials?.SessionToken;
  if (typeof credentials?.AccessKeyId !== 'string' || !credentials.AccessKeyId ||
      typeof credentials?.SecretAccessKey !== 'string' || !credentials.SecretAccessKey ||
      typeof sessionToken !== 'string' || !sessionToken) {
    throw new Error('Temporary AWS customer-secret reader credentials are incomplete.');
  }
  if (typeof fetchImpl !== 'function') throw new Error('AWS Secrets Manager fetch implementation is unavailable.');
  const host = 'secretsmanager.' + REGION + '.amazonaws.com';
  const body = JSON.stringify({ SecretId: secretId });
  const payloadHash = createHash('sha256').update(body).digest('hex');
  const now = clock();
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new Error('AWS customer-secret request clock is invalid.');
  const amzDate = now.toISOString().replace(/[-:.]/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const signedHeaders = 'content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target';
  const canonicalHeaders = [
    'content-type:application/x-amz-json-1.1',
    'host:' + host,
    'x-amz-content-sha256:' + payloadHash,
    'x-amz-date:' + amzDate,
    'x-amz-security-token:' + sessionToken,
    'x-amz-target:secretsmanager.GetSecretValue',
    '',
  ].join('\n');
  const canonicalRequest = ['POST', '/', '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const scope = dateStamp + '/' + REGION + '/secretsmanager/aws4_request';
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    scope,
    createHash('sha256').update(canonicalRequest).digest('hex'),
  ].join('\n');
  const hmac = (key, value) => createHmac('sha256', key).update(value).digest();
  const dateKey = hmac(Buffer.from('AWS4' + credentials.SecretAccessKey, 'utf8'), dateStamp);
  const regionKey = hmac(dateKey, REGION);
  const serviceKey = hmac(regionKey, 'secretsmanager');
  const signingKey = hmac(serviceKey, 'aws4_request');
  const signature = hmac(signingKey, stringToSign).toString('hex');
  dateKey.fill(0);
  regionKey.fill(0);
  serviceKey.fill(0);
  signingKey.fill(0);
  const authorization = 'AWS4-HMAC-SHA256 Credential=' + credentials.AccessKeyId + '/' + scope +
    ', SignedHeaders=' + signedHeaders + ', Signature=' + signature;
  const response = await fetchImpl('https://' + host + '/', {
    method: 'POST',
    headers: {
      authorization,
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      'x-amz-security-token': sessionToken,
      'x-amz-target': 'secretsmanager.GetSecretValue',
    },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new Error('Could not read the dedicated TradeMate DII customer secret.');
  let result;
  try { result = await response.json(); } catch { throw new Error('TradeMate DII customer secret response was invalid.'); }
  if (typeof result?.SecretString !== 'string' || !result.SecretString) {
    throw new Error('TradeMate DII customer secret is unavailable as a SecretString.');
  }
  return result.SecretString;
}

export async function installTradeMateCustomerEnv({
  identityEnvFile = IDENTITY_ENV_FILE,
  customerEnvFile = CUSTOMER_ENV_FILE,
  readFile = readFileSync,
  writeFile = writeFileSync,
  mkdir = mkdirSync,
  mkdtemp = mkdtempSync,
  rename = renameSync,
  remove = rmSync,
  chmod = chmodSync,
  chown = chownSync,
  credentialProviderFactory = defaultCredentialProvider,
  readSecret = defaultReadSecret,
  fetchImpl = globalThis.fetch,
  uid = typeof process.getuid === 'function' ? process.getuid() : null,
} = {}) {
  if (uid !== 0) throw new Error('Run the TradeMate DII customer environment installer as root.');
  const identityEnv = parseEnvFile(readFile(identityEnvFile, 'utf8'));
  required(identityEnv.IDENTITY_AWS_WORKLOAD_ISSUER, 'DII workload OIDC issuer');
  required(identityEnv.IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT, 'DII workload token endpoint');
  required(identityEnv.IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL, 'DII workload KMS signing proxy URL');
  required(identityEnv.IDENTITY_AWS_WORKLOAD_KMS_KEY_ID, 'DII workload KMS signing key ID');
  required(identityEnv.IDENTITY_AWS_WORKLOAD_KMS_KID, 'DII workload KMS signing key identifier');
  required(identityEnv.IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON, 'DII workload public JWKS');
  const accessAudience = required(identityEnv.IDENTITY_AWS_WORKLOAD_ACCESS_AUD, 'Cloudflare Access audience');

  const credentials = await credentialProviderFactory({ env: identityEnv, fetchImpl })();
  const secretString = await readSecret({ credentials, secretId: SECRET_ID, fetchImpl });
  let secret;
  try { secret = JSON.parse(secretString); } catch { throw new Error('TradeMate DII customer secret is not valid JSON.'); }
  const values = validateCustomerSecret(secret, accessAudience);
  const output = [
    'TRADEMATE_IDENTITY_DATABASE_URL=' + values.databaseUrl,
    'IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY=' + values.totpKey,
    'TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY=' + values.rateLimitHmacKey,
    'IDENTITY_AWS_WORKLOAD_ACCESS_AUD=' + values.accessAudience,
    '',
  ].join('\n');

  const directory = customerEnvFile.slice(0, customerEnvFile.lastIndexOf('/')) || '/etc/metadusk-dii';
  mkdir(directory, { recursive: true, mode: 0o750 });
  const tempDirectory = mkdtemp(join(directory, '.trademate-customer-env-'));
  const tempFile = join(tempDirectory, 'customer.env');
  try {
    writeFile(tempFile, output, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    chown(tempFile, 0, 0);
    chmod(tempFile, 0o600);
    rename(tempFile, customerEnvFile);
    chown(customerEnvFile, 0, 0);
    chmod(customerEnvFile, 0o600);
  } finally {
    remove(tempDirectory, { recursive: true, force: true });
  }
  return Object.freeze({ path: customerEnvFile, fields: 4 });
}

if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href) {
  installTradeMateCustomerEnv()
    .then(result => process.stdout.write('Installed TradeMate DII customer environment file (' + result.fields + ' fields).\n'))
    .catch(() => {
      process.stderr.write('TradeMate DII customer environment installation failed; no secret values were logged.\n');
      process.exitCode = 1;
    });
}
