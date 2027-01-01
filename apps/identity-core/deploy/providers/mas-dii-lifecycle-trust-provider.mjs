import { readFile, stat } from 'node:fs/promises';
import { createPrivateKey, createPublicKey, verify as cryptoVerify, X509Certificate } from 'node:crypto';
import { createKmsRestClient } from '../../src/aws-kms-signing-provider.mjs';

const REGION = 'eu-north-1';
const DII_IDENTITY = 'spiffe://metadusk/dii/production';
const RESPONSE_KMS_KEY_ID = '08ba7bb6-7279-44b0-83d3-2c90d479c9ca';
const RESPONSE_KEY_ID = 'dii-mas-response-ed25519-v1';
const LIFECYCLE_PATH = '/v1/internal/dii/identity-lifecycle';

function required(env, name, maximum = 4096) {
  const value = env[name];
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(name + ' is required by the DII MAS lifecycle trust provider.');
  }
  return value;
}
function fingerprint(value) { return String(value ?? '').replaceAll(':', '').toUpperCase(); }
async function readKeyFile(env, name) {
  const path = required(env, name, 4096);
  const metadata = await stat(path);
  if (!metadata.isFile() || (metadata.mode & 0o077) !== 0) {
    throw new Error(name + ' must reference a regular owner-only file.');
  }
  return readFile(path, 'utf8');
}
function parsePublicKey(result) {
  if (result?.KeySpec !== 'ECC_NIST_EDWARDS25519' || // gitleaks:allow — public AWS KMS key-spec enum, not a credential.
      result?.KeyUsage !== 'SIGN_VERIFY' || !result.PublicKey) {
    throw new Error('DII lifecycle request KMS public key is not an Ed25519 signing key.');
  }
  const der = result.PublicKey instanceof Uint8Array
    ? Buffer.from(result.PublicKey)
    : typeof result.PublicKey === 'string'
      ? Buffer.from(result.PublicKey, 'base64') : null;
  if (!der?.length) throw new Error('DII lifecycle request KMS public key is unavailable.');
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('DII lifecycle request public key must be Ed25519.');
  }
  return key;
}

/**
 * Loads a distinct KMS-backed DII -> MAS lifecycle request key and a dedicated
 * DII client certificate. It never creates either resource or falls back to
 * the existing DII response-signing key.
 */
export async function createDiiMasLifecycleTrustProvider({ env = process.env, kmsClient } = {}) {
  if (required(env, 'AWS_REGION') !== REGION) {
    throw new Error('DII MAS lifecycle request signing is restricted to eu-north-1.');
  }
  const kmsKeyId = required(env, 'DII_MAS_LIFECYCLE_REQUEST_KMS_KEY_ID', 256);
  if (kmsKeyId === RESPONSE_KMS_KEY_ID) {
    throw new Error('DII lifecycle requests must use a distinct KMS key from DII response signing.');
  }
  const keyId = required(env, 'DII_MAS_LIFECYCLE_REQUEST_KEY_ID', 128);
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(keyId) || keyId === RESPONSE_KEY_ID) {
    throw new Error('DII lifecycle request signing key ID is invalid or reuses the response key ID.');
  }
  const endpoint = new URL(required(env, 'DII_MAS_LIFECYCLE_ENDPOINT', 2048));
  const authority = required(env, 'DII_MAS_LIFECYCLE_AUTHORITY', 255);
  if (endpoint.protocol !== 'https:' || endpoint.host.toLowerCase() !== authority.toLowerCase() ||
      endpoint.pathname !== LIFECYCLE_PATH || endpoint.search || endpoint.hash ||
      endpoint.username || endpoint.password) {
    throw new Error('DII MAS lifecycle endpoint must be the exact HTTPS MAS authority and route.');
  }

  const [certificatePem, privateKeyPem] = await Promise.all([
    readFile(required(env, 'DII_MAS_LIFECYCLE_CLIENT_CERTIFICATE_FILE', 4096), 'utf8'),
    readKeyFile(env, 'DII_MAS_LIFECYCLE_CLIENT_PRIVATE_KEY_FILE'),
  ]);
  const certificate = new X509Certificate(certificatePem);
  const privateKey = createPrivateKey(privateKeyPem);
  const derivedPublicKey = createPublicKey(privateKey);
  if (derivedPublicKey.export({ type: 'spki', format: 'der' }).compare(
      certificate.publicKey.export({ type: 'spki', format: 'der' })) !== 0) {
    throw new Error('DII MAS lifecycle client private key does not match its certificate.');
  }
  if (!certificate.subjectAltName?.includes('URI:' + DII_IDENTITY)) {
    throw new Error('DII MAS lifecycle client certificate must carry the production DII SPIFFE identity.');
  }
  const certificateFingerprint = fingerprint(certificate.fingerprint256);
  const expectedFingerprint = fingerprint(required(env, 'DII_MAS_LIFECYCLE_CLIENT_CERT_SHA256', 95));
  if (!/^[A-F0-9]{64}$/.test(certificateFingerprint) ||
      !/^[A-F0-9]{64}$/.test(expectedFingerprint) ||
      certificateFingerprint !== expectedFingerprint) {
    throw new Error('DII MAS lifecycle client certificate fingerprint does not match the configured pin.');
  }
  const validFrom = Date.parse(certificate.validFrom);
  const validTo = Date.parse(certificate.validTo);
  if (!Number.isFinite(validFrom) || !Number.isFinite(validTo) ||
      validFrom > Date.now() || validTo <= Date.now()) {
    throw new Error('DII MAS lifecycle client certificate is not currently valid.');
  }

  // Lifecycle signing uses the dedicated first-party OIDC role, not the generic
  // DII/TradeMate signer role or the EC2 instance profile.
  const lifecycleKmsRoleArn = required(env, 'DII_MAS_LIFECYCLE_KMS_WEB_IDENTITY_ROLE_ARN', 512);
  if (!/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(lifecycleKmsRoleArn)) {
    throw new Error('DII lifecycle KMS web-identity role ARN is invalid.');
  }
  const kmsEnv = { ...env, IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: lifecycleKmsRoleArn };
  const kms = kmsClient ?? createKmsRestClient({ region: REGION, env: kmsEnv });
  try {
    const metadata = await kms.send({ operation: 'DescribeKey', input: { KeyId: kmsKeyId } });
    const keyMetadata = metadata?.KeyMetadata;
    if (keyMetadata?.Enabled !== true || keyMetadata?.KeyState !== 'Enabled' ||
        keyMetadata?.KeySpec !== 'ECC_NIST_EDWARDS25519' || // gitleaks:allow — public AWS KMS key-spec enum, not a credential.
        keyMetadata?.KeyUsage !== 'SIGN_VERIFY') {
      throw new Error('Dedicated DII lifecycle request KMS key is not enabled Ed25519 SIGN_VERIFY.');
    }
    const publicResult = await kms.send({ operation: 'GetPublicKey', input: { KeyId: kmsKeyId } });
    const publicKey = parsePublicKey(publicResult);
    const requestPublicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });

    async function sign(bytes) {
      if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > 16 * 1024) {
        throw new TypeError('DII lifecycle request signing input must be bounded exact bytes.');
      }
      const message = Buffer.from(bytes);
      const result = await kms.send({
        operation: 'Sign',
        input: {
          KeyId: kmsKeyId,
          Message: message,
          MessageType: 'RAW',
          SigningAlgorithm: 'ED25519_SHA_512',
        },
      });
      const signature = result?.Signature instanceof Uint8Array
        ? Buffer.from(result.Signature)
        : typeof result?.Signature === 'string'
          ? Buffer.from(result.Signature, 'base64') : null;
      if (!signature || signature.byteLength !== 64 ||
          !cryptoVerify(null, message, publicKey, signature)) {
        throw new Error('DII lifecycle request KMS signature failed local Ed25519 verification.');
      }
      return new Uint8Array(signature);
    }

    async function healthCheck() {
      try {
        if (Date.parse(certificate.validTo) <= Date.now()) return false;
        const current = await kms.send({ operation: 'DescribeKey', input: { KeyId: kmsKeyId } });
        return current?.KeyMetadata?.Enabled === true &&
          current.KeyMetadata.KeyState === 'Enabled' &&
          current.KeyMetadata.KeySpec === 'ECC_NIST_EDWARDS25519' && // gitleaks:allow — public AWS KMS key-spec enum, not a credential.
          current.KeyMetadata.KeyUsage === 'SIGN_VERIFY';
      } catch { return false; }
    }

    const signingKeyProvider = async () => Object.freeze({
      active: await healthCheck(),
      keyId,
      sign,
      healthCheck,
    });
    return Object.freeze({
      endpoint: endpoint.href,
      expectedAuthority: authority,
      tlsOptions: Object.freeze({ cert: certificatePem, key: privateKeyPem }),
      keyId,
      requestPublicKeyPem,
      clientCertificateFingerprintSha256: certificateFingerprint,
      signingKeyProvider,
      healthCheck,
      close: () => kms.destroy?.(),
    });
  } catch (error) {
    kms.destroy?.();
    throw error;
  }
}

export default createDiiMasLifecycleTrustProvider;
