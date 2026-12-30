import { Buffer } from 'node:buffer';
import { accessSync, constants, lstatSync, statSync } from 'node:fs';
import { loadMfaEncryptionKey, validateDurableStagingEnvironment } from '../src/staging-durability.mjs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const AUTH_MODULE_ENV_VARS = Object.freeze([
  'IDENTITY_CUSTOMER_PROVIDER_MODULE',
  'IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE',
]);
const REQUIRED_MODULE_ENV_VARS = Object.freeze([
  'IDENTITY_CUSTOMER_METADATA_STORE_MODULE',
  'IDENTITY_SIGNING_KEY_PROVIDER_MODULE',
  'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE',
]);

function validateTrustedModulePath(errors, name, value, trustedOwnerUid, allowedBuiltins = null) {
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(name + ' must point to a trusted provider module.');
    return;
  }
  if (value.startsWith('builtin:')) {
    if (allowedBuiltins && !allowedBuiltins.includes(value)) errors.push(name + ' selects an unsupported built-in provider for delegated production.');
    return;
  }
  if (!isAbsolute(value)) {
    errors.push(name + ' must use an absolute path in the first-party staging profile.');
    return;
  }
  try {
    const modulePath = resolve(value);
    accessSync(modulePath, constants.R_OK);
    const linkStat = lstatSync(modulePath);
    const stat = statSync(modulePath);
    if (linkStat.isSymbolicLink() || !stat.isFile()) errors.push(name + ' must point directly to a regular file, not a symbolic link.');
    else if (stat.uid !== trustedOwnerUid && stat.uid !== 0) errors.push(name + ' must be owned by root or the trusted deployment account.');
    else if ((stat.mode & 0o022) !== 0) errors.push(name + ' must not be group-writable or world-writable.');
    let directory = dirname(modulePath);
    while (true) {
      const directoryStat = statSync(directory);
      if (directoryStat.uid !== trustedOwnerUid && directoryStat.uid !== 0) {
        errors.push(name + ' must be stored under directories owned by the trusted deployment account.');
        break;
      }
      if ((directoryStat.mode & 0o022) !== 0) {
        errors.push(name + ' must be stored under directories that are not group-writable or world-writable.');
        break;
      }
      const parent = dirname(directory);
      if (parent === directory) break;
      directory = parent;
    }
  } catch {
    errors.push(name + ' does not point to a readable provider module.');
  }
}

function validateDelegatedProductionEnvironment(env, nodeVersion, trustedOwnerUid) {
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV !== 'production') errors.push('Set NODE_ENV=production for the delegated production profile.');
  if (env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'true') errors.push('Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true.');
  const releaseId = env.IDENTITY_PRODUCTION_RELEASE_ID ?? '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(releaseId) || /^(?:replace|inject|placeholder|todo)(?:[-_:]|$)/i.test(releaseId)) {
    errors.push('Production requires a valid, non-placeholder IDENTITY_PRODUCTION_RELEASE_ID.');
  }
  if (env.IDENTITY_RUNTIME_PROFILE !== 'delegated-production') errors.push('IDENTITY_RUNTIME_PROFILE must be delegated-production.');
  if (env.IDENTITY_AUTHORITY !== 'customer') errors.push('Delegated production requires IDENTITY_AUTHORITY=customer.');
  if (env.IDENTITY_PERSISTENCE !== 'memory') errors.push('Delegated production requires IDENTITY_PERSISTENCE=memory; durable state belongs to customer providers.');
  if (env.IDENTITY_AUTO_MIGRATE === 'true') errors.push('Automatic migrations are forbidden in delegated production.');
  if (env.IDENTITY_STAGING_DURABLE === 'true' || env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true') errors.push('Staging runtime profiles cannot be enabled in delegated production.');
  const hasOidcProvider = typeof env.IDENTITY_CUSTOMER_PROVIDER_MODULE === 'string' && env.IDENTITY_CUSTOMER_PROVIDER_MODULE.trim() !== '';
  const hasDatabaseAuthProvider = typeof env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE === 'string' && env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE.trim() !== '';
  if (hasOidcProvider === hasDatabaseAuthProvider) errors.push('Delegated production requires exactly one customer authority provider: OIDC or customer database authentication.');
  if (env.IDENTITY_CUSTOMER_PROVIDER_MODULE === 'builtin:oidc') {
    for (const name of ['IDENTITY_OIDC_ISSUER', 'IDENTITY_OIDC_CLIENT_ID', 'IDENTITY_OIDC_CLIENT_SECRET', 'IDENTITY_OIDC_REDIRECT_URI', 'IDENTITY_OIDC_SESSION_ENCRYPTION_KEY']) {
      if (typeof env[name] !== 'string' || !env[name].trim()) errors.push(name + ' is required by the delegated OIDC identity provider.');
    }
    try {
      const oidcIssuer = new URL(env.IDENTITY_OIDC_ISSUER ?? '');
      if (oidcIssuer.protocol !== 'https:' || oidcIssuer.username || oidcIssuer.password || oidcIssuer.search || oidcIssuer.hash) errors.push('IDENTITY_OIDC_ISSUER must be a canonical HTTPS URL.');
    } catch { errors.push('IDENTITY_OIDC_ISSUER must be a valid HTTPS URL.'); }
    try {
      const redirect = new URL(env.IDENTITY_OIDC_REDIRECT_URI ?? '');
      if (redirect.protocol !== 'https:' || redirect.username || redirect.password || redirect.hash) errors.push('IDENTITY_OIDC_REDIRECT_URI must be a valid HTTPS callback URL.');
    } catch { errors.push('IDENTITY_OIDC_REDIRECT_URI must be a valid HTTPS callback URL.'); }
    if (typeof env.IDENTITY_OIDC_SESSION_ENCRYPTION_KEY === 'string') {
      const key = Buffer.from(env.IDENTITY_OIDC_SESSION_ENCRYPTION_KEY, 'base64url');
      if (key.length !== 32 || key.toString('base64url') !== env.IDENTITY_OIDC_SESSION_ENCRYPTION_KEY) errors.push('IDENTITY_OIDC_SESSION_ENCRYPTION_KEY must be a canonical 32-byte base64url key.');
    }
  }
  if (env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE === 'builtin:remote-http') {
    try {
      const metadataApi = new URL(env.IDENTITY_CUSTOMER_METADATA_API_URL ?? '');
      if (metadataApi.protocol !== 'https:' || metadataApi.username || metadataApi.password || metadataApi.search || metadataApi.hash || metadataApi.pathname !== '/') errors.push('IDENTITY_CUSTOMER_METADATA_API_URL must be an HTTPS origin without credentials, path, query or fragment.');
    } catch { errors.push('IDENTITY_CUSTOMER_METADATA_API_URL must be a valid HTTPS origin.'); }
    const metadataToken = env.IDENTITY_CUSTOMER_METADATA_API_TOKEN;
    if (typeof metadataToken !== 'string' || metadataToken.length < 32 || metadataToken.length > 4096 || /[\r\n]/.test(metadataToken)) errors.push('IDENTITY_CUSTOMER_METADATA_API_TOKEN must be a protected token of at least 32 characters.');
  }
  if (!env.IDENTITY_CUSTOMER_TENANT_ID || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_CUSTOMER_TENANT_ID)) {
    errors.push('A valid IDENTITY_CUSTOMER_TENANT_ID is required.');
  }
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true for every production provider.');
  const databaseVariables = ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL'];
  for (const name of databaseVariables) if (typeof env[name] === 'string' && env[name].trim()) errors.push(name + ' must not be configured in delegated production.');
  const port = Number(env.PORT ?? 8788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT must be an integer between 1 and 65535.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'container';
  if (!['systemd', 'container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const allowedHosts = networkMode === 'container' ? ['0.0.0.0', '::'] : ['127.0.0.1', '::1'];
  if (!allowedHosts.includes(env.HOST ?? (networkMode === 'container' ? '0.0.0.0' : '127.0.0.1'))) {
    errors.push(networkMode === 'container' ? 'Container profile HOST must bind to 0.0.0.0 or ::.' : 'Systemd profile HOST must be loopback (127.0.0.1 or ::1).');
  }
  try {
    const issuer = new URL(env.IDENTITY_ISSUER ?? '');
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL without credentials, query or fragment.');
  } catch { errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.'); }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length) errors.push('IDENTITY_TOKEN_AUDIENCES must contain at least one configured audience.');
  if (hasOidcProvider) validateTrustedModulePath(errors, 'IDENTITY_CUSTOMER_PROVIDER_MODULE', env.IDENTITY_CUSTOMER_PROVIDER_MODULE, trustedOwnerUid, ['builtin:oidc']);
  if (hasDatabaseAuthProvider) validateTrustedModulePath(errors, 'IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE', env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE, trustedOwnerUid);
  if (hasDatabaseAuthProvider) {
    try {
      const databaseUrl = new URL(env.TRADEMATE_IDENTITY_DATABASE_URL ?? '');
      if (!['postgres:', 'postgresql:'].includes(databaseUrl.protocol) ||
          databaseUrl.hostname !== 'dii-db-egress' || databaseUrl.port !== '5432' ||
          databaseUrl.pathname !== '/trademate' || databaseUrl.username !== 'trademate_identity_login' ||
          !databaseUrl.password || databaseUrl.search || databaseUrl.hash) {
        errors.push('TRADEMATE_IDENTITY_DATABASE_URL must use the fixed private DII-to-TradeMate PostgreSQL egress endpoint.');
      }
    } catch { errors.push('TRADEMATE_IDENTITY_DATABASE_URL must be a valid TradeMate PostgreSQL URL.'); }
    if (env.TRADEMATE_IDENTITY_PGSSLMODE !== 'verify-full' ||
        !/^[A-Za-z0-9.-]+\.rds\.amazonaws\.com$/.test(env.TRADEMATE_IDENTITY_PGSSL_SERVERNAME ?? '') ||
        !isAbsolute(env.TRADEMATE_IDENTITY_PGSSLROOTCERT ?? '')) {
      errors.push('TradeMate customer PostgreSQL requires TLS verify-full, the exact RDS certificate hostname, and an absolute CA bundle path.');
    }
    if (!/^[a-f0-9]{64}$/i.test(env.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY ?? '')) {
      errors.push('IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY must be a 32-byte hexadecimal key.');
    }
    const rateLimitKey = env.TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY;
    const decodedRateLimitKey = typeof rateLimitKey === 'string' ? Buffer.from(rateLimitKey, 'base64url') : Buffer.alloc(0);
    if (decodedRateLimitKey.length !== 32 || decodedRateLimitKey.toString('base64url') !== rateLimitKey) {
      errors.push('TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY must be a canonical 32-byte base64url key.');
    }
    if (env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE !== 'builtin:aws-kms') {
      errors.push('TradeMate customer database authority requires the AWS KMS identity signing provider.');
    }
    if (env.AWS_REGION !== 'eu-north-1' || env.AWS_EC2_METADATA_DISABLED !== 'true' || env.AWS_USE_DUALSTACK_ENDPOINT !== 'true') {
      errors.push('DII production AWS calls must use eu-north-1 dual-stack endpoints with EC2 metadata disabled inside the identity container.');
    }
    for (const name of ['IDENTITY_KMS_TENANT_ID', 'IDENTITY_KMS_KEY_NAMESPACE', 'IDENTITY_KMS_ACTIVE_KEY_ID', 'IDENTITY_KMS_NEXT_KEY_ID', 'IDENTITY_KMS_VERIFY_KEY_IDS', 'IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN']) {
      if (typeof env[name] !== 'string' || !env[name].trim()) errors.push(name + ' is required for the TradeMate production signing key set.');
    }
    if (env.IDENTITY_KMS_ACTIVE_KEY_ID && env.IDENTITY_KMS_ACTIVE_KEY_ID === env.IDENTITY_KMS_NEXT_KEY_ID) {
      errors.push('IDENTITY_KMS_ACTIVE_KEY_ID and IDENTITY_KMS_NEXT_KEY_ID must be distinct.');
    }
    const verifyIds = String(env.IDENTITY_KMS_VERIFY_KEY_IDS ?? '').split(',').map(value => value.trim()).filter(Boolean);
    if (env.IDENTITY_KMS_ACTIVE_KEY_ID && !verifyIds.includes(env.IDENTITY_KMS_ACTIVE_KEY_ID)) errors.push('IDENTITY_KMS_VERIFY_KEY_IDS must include the active signing key.');
    if (env.IDENTITY_KMS_NEXT_KEY_ID && !verifyIds.includes(env.IDENTITY_KMS_NEXT_KEY_ID)) errors.push('IDENTITY_KMS_VERIFY_KEY_IDS must include the next signing key.');
    if (!/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_-]{1,64}$/.test(env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN ?? '')) {
      errors.push('IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN must be a valid IAM role ARN.');
    }
    const expectedProxyUrls = {
      IDENTITY_KMS_STS_PROXY_URL: 'http://dii-db-egress:8443/sts/AssumeRoleWithWebIdentity',
      IDENTITY_KMS_API_PROXY_URL: 'http://dii-db-egress:8443/kms',
      IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL: 'http://dii-db-egress:8443/oidc/sign',
      IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL: 'http://dii-email-egress:8080/access/certs',
    };
    for (const [name, expected] of Object.entries(expectedProxyUrls)) {
      if (env[name] !== expected) errors.push(name + ' must use the DII-only internal egress proxy endpoint.');
    }
    if (!/^[0-9a-f-]{36}$/i.test(env.IDENTITY_AWS_WORKLOAD_KMS_KEY_ID ?? '') ||
        !/^aws-email-[0-9a-f]{24}$/.test(env.IDENTITY_AWS_WORKLOAD_KMS_KID ?? '')) {
      errors.push('DII workload OIDC KMS key identifiers are invalid.');
    }
    try {
      const issuer = new URL(env.IDENTITY_AWS_WORKLOAD_ISSUER ?? '');
      if (issuer.protocol !== 'https:' || issuer.hostname !== 'dii-aws-oidc-prod.trademate.cfd' || issuer.pathname !== '/aws-email-oidc' || issuer.username || issuer.password || issuer.search || issuer.hash) {
        errors.push('IDENTITY_AWS_WORKLOAD_ISSUER must use the dedicated DII production OIDC issuer.');
      }
    } catch { errors.push('IDENTITY_AWS_WORKLOAD_ISSUER must be a valid HTTPS URL.'); }
    try {
      const tokenEndpoint = new URL(env.IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT ?? '');
      if (tokenEndpoint.protocol !== 'https:' || tokenEndpoint.hostname !== 'dii-aws-oidc-token.trademate.cfd' || tokenEndpoint.pathname !== '/aws-email-oidc/token' || tokenEndpoint.username || tokenEndpoint.password || tokenEndpoint.search || tokenEndpoint.hash) {
        errors.push('IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT must use the protected DII production token endpoint.');
      }
    } catch { errors.push('IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT must be a valid HTTPS URL.'); }
    const accessAudience = env.IDENTITY_AWS_WORKLOAD_ACCESS_AUD;
    if (typeof accessAudience !== 'string' || accessAudience.length < 32 || accessAudience.length > 256 || /[\\r\\n]/.test(accessAudience)) {
      errors.push('IDENTITY_AWS_WORKLOAD_ACCESS_AUD must be a valid Cloudflare Access audience.');
    }
    try {
      const jwks = JSON.parse(env.IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON ?? '');
      const key = jwks?.keys?.[0];
      if (!Array.isArray(jwks?.keys) || jwks.keys.length !== 1 || !key ||
          key.kty !== 'EC' || key.crv !== 'P-384' || key.alg !== 'ES384' || key.use !== 'sig' ||
          key.kid !== env.IDENTITY_AWS_WORKLOAD_KMS_KID || typeof key.x !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(key.x) ||
          typeof key.y !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(key.y) || Object.hasOwn(key, 'd')) {
        errors.push('IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON must contain the matching public-only ES384 workload key.');
      }
    } catch { errors.push('IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON must contain valid public-only JWKS JSON.'); }
  }
  validateTrustedModulePath(errors, 'IDENTITY_CUSTOMER_METADATA_STORE_MODULE', env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE, trustedOwnerUid, ['builtin:remote-http', 'builtin:postgres']);
  validateTrustedModulePath(errors, 'IDENTITY_SIGNING_KEY_PROVIDER_MODULE', env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE, trustedOwnerUid, ['builtin:cloudflare-remote', 'builtin:aws-kms']);
  validateTrustedModulePath(errors, 'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE', env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE, trustedOwnerUid, ['builtin:redis', 'builtin:postgres']);
  if (env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE === 'builtin:cloudflare-remote') {
    try {
      const signerUrl = new URL(env.IDENTITY_SIGNER_URL ?? '');
      if (signerUrl.protocol !== 'https:' || signerUrl.username || signerUrl.password || signerUrl.search || signerUrl.hash || signerUrl.pathname !== '/') errors.push('IDENTITY_SIGNER_URL must be an HTTPS Worker origin without credentials, path, query or fragment.');
    } catch { errors.push('IDENTITY_SIGNER_URL must be a valid HTTPS Worker origin.'); }
    const signerSecret = env.IDENTITY_SIGNER_SHARED_SECRET;
    if (typeof signerSecret !== 'string' || signerSecret.length < 32 || signerSecret.length > 4096 || /[\r\n]/.test(signerSecret)) errors.push('IDENTITY_SIGNER_SHARED_SECRET must be a protected secret of at least 32 characters.');
    const publicKeys = env.IDENTITY_SIGNING_PUBLIC_KEYS_JSON;
    try {
      const parsedKeys = JSON.parse(publicKeys ?? '');
      if (typeof publicKeys !== 'string' || publicKeys.length > 5000 || !parsedKeys || typeof parsedKeys !== 'object' ||
          typeof parsedKeys.activeKid !== 'string' || !Array.isArray(parsedKeys.keys) || parsedKeys.keys.length < 1 || parsedKeys.keys.length > 12) {
        errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain an active key and 1 to 12 public keys.');
      }
    } catch { errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain valid public-only JSON.'); }
  }
  if (env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE === 'builtin:postgres') {
    try {
      const databaseUrl = new URL(env.IDENTITY_CUSTOMER_METADATA_DATABASE_URL ?? '');
      if (!['postgres:', 'postgresql:'].includes(databaseUrl.protocol) || !databaseUrl.hostname || databaseUrl.pathname === '/' || !databaseUrl.pathname || !databaseUrl.username || !databaseUrl.password || /replace|inject|placeholder|todo/i.test(databaseUrl.hostname + databaseUrl.username + databaseUrl.password) || databaseUrl.hostname.includes('.example.')) errors.push('IDENTITY_CUSTOMER_METADATA_DATABASE_URL must be a real PostgreSQL URL with protected credentials.');
    } catch { errors.push('IDENTITY_CUSTOMER_METADATA_DATABASE_URL must be a valid PostgreSQL database URL.'); }
  }
  if (['builtin:redis', 'builtin:postgres'].includes(env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE)) {
    if (env.IDENTITY_RATE_LIMIT_TENANT_ID !== env.IDENTITY_CUSTOMER_TENANT_ID) errors.push('IDENTITY_RATE_LIMIT_TENANT_ID must exactly match IDENTITY_CUSTOMER_TENANT_ID.');
    const hmac = env.IDENTITY_RATE_LIMIT_HMAC_KEY;
    const decodedHmac = typeof hmac === 'string' ? Buffer.from(hmac, 'base64url') : Buffer.alloc(0);
    if (decodedHmac.length !== 32 || decodedHmac.toString('base64url') !== hmac) errors.push('IDENTITY_RATE_LIMIT_HMAC_KEY must be a canonical 32-byte base64url key.');
  }
  if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'builtin:redis') {
    try {
      const redisUrl = new URL(env.IDENTITY_RATE_LIMIT_REDIS_URL ?? '');
      if (!['redis:', 'rediss:'].includes(redisUrl.protocol) || !redisUrl.hostname) errors.push('IDENTITY_RATE_LIMIT_REDIS_URL must be a valid Redis URL.');
      else if (redisUrl.protocol !== 'rediss:' && !['localhost', '127.0.0.1', '[::1]'].includes(redisUrl.hostname)) errors.push('Remote Redis rate-limit endpoints must use rediss:// TLS.');
    } catch { errors.push('IDENTITY_RATE_LIMIT_REDIS_URL must be a valid Redis URL.'); }
  }
  if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'builtin:postgres') {
    try {
      const databaseUrl = new URL(env.IDENTITY_RATE_LIMIT_POSTGRES_URL ?? '');
      if (!['postgres:', 'postgresql:'].includes(databaseUrl.protocol) || !databaseUrl.hostname || databaseUrl.pathname === '/' || !databaseUrl.pathname || !databaseUrl.username || !databaseUrl.password || /replace|inject|placeholder|todo/i.test(databaseUrl.hostname + databaseUrl.username + databaseUrl.password) || databaseUrl.hostname.includes('.example.')) errors.push('IDENTITY_RATE_LIMIT_POSTGRES_URL must be a real PostgreSQL URL with protected credentials.');
    } catch { errors.push('IDENTITY_RATE_LIMIT_POSTGRES_URL must be a valid PostgreSQL database URL.'); }
  }
  return Object.freeze({ ok: errors.length === 0, errors: Object.freeze(errors) });
}


function validateStandaloneProductionEnvironment(env, nodeVersion) {
  const errors = ['Standalone production is not qualified for full identity parity; production preflight is blocked until the shared capability-conformance suite passes for this mode.'];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV !== 'production') errors.push('Set NODE_ENV=production for standalone production.');
  if (env.IDENTITY_RUNTIME_PROFILE !== 'standalone') errors.push('IDENTITY_RUNTIME_PROFILE must be standalone.');
  if (env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'true') errors.push('Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true.');
  const releaseId = env.IDENTITY_PRODUCTION_RELEASE_ID ?? '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(releaseId) || /^(?:replace|inject|placeholder|todo)(?:[-_:]|$)/i.test(releaseId)) {
    errors.push('Production requires a valid, non-placeholder IDENTITY_PRODUCTION_RELEASE_ID.');
  }
  if (env.IDENTITY_AUTHORITY !== 'customer') errors.push('Standalone production requires IDENTITY_AUTHORITY=customer.');
  if (env.IDENTITY_PERSISTENCE !== 'memory' || env.IDENTITY_AUTO_MIGRATE !== 'false') errors.push('Standalone production requires memory-only persistence and disabled migrations.');
  if (env.IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE !== 'true') errors.push('Set IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE=true to acknowledge that all local records are lost on restart.');
  if (env.IDENTITY_STANDALONE_SINGLE_INSTANCE !== 'true') errors.push('IDENTITY_STANDALONE_SINGLE_INSTANCE must be true; shared state is not supported.');
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true.');
  if (env.IDENTITY_CUSTOMER_PROVIDER_MODULE || env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE ||
      env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE || env.IDENTITY_CUSTOMER_TENANT_ID ||
      env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE) {
    errors.push('Standalone production cannot configure customer identity, metadata, tenant or external rate-limiter providers.');
  }
  for (const name of ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL',
    'IDENTITY_CUSTOMER_METADATA_DATABASE_URL','IDENTITY_RATE_LIMIT_POSTGRES_URL','IDENTITY_RATE_LIMIT_REDIS_URL']) {
    if (typeof env[name] === 'string' && env[name].trim()) errors.push(name + ' must not be configured in standalone production.');
  }
  if (env.IDENTITY_STAGING_DURABLE === 'true' || env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true') errors.push('Staging profiles cannot be enabled in standalone production.');
  const port = Number(env.PORT ?? 8788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT must be an integer between 1 and 65535.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'container';
  if (!['systemd','container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const allowedHosts = networkMode === 'container' ? ['0.0.0.0','::'] : ['127.0.0.1','::1'];
  if (!allowedHosts.includes(env.HOST ?? (networkMode === 'container' ? '0.0.0.0' : '127.0.0.1'))) {
    errors.push(networkMode === 'container' ? 'Container profile HOST must bind to 0.0.0.0 or ::.' : 'Systemd profile HOST must be loopback (127.0.0.1 or ::1).');
  }
  try {
    const issuer = new URL(env.IDENTITY_ISSUER ?? '');
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL.');
  } catch { errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.'); }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length || audiences.some(value => /^(replace|inject|placeholder|todo)/i.test(value))) errors.push('IDENTITY_TOKEN_AUDIENCES must contain real audience values.');
  // Standalone does not expose OAuth/OIDC/federation token issuance, so a
  // signing provider is not a universal dependency. If explicitly configured,
  // validate the managed signer; local ephemeral keys are never exposed.
  const signerModule = env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE;
  if (signerModule && signerModule !== 'builtin:cloudflare-remote') {
    errors.push('Standalone supports only the optional managed Cloudflare signing adapter.');
  }
  if (signerModule === 'builtin:cloudflare-remote') {
    validateTrustedModulePath(errors, 'IDENTITY_SIGNING_KEY_PROVIDER_MODULE', signerModule, 0, ['builtin:cloudflare-remote']);
    try {
      const signerUrl = new URL(env.IDENTITY_SIGNER_URL ?? '');
      if (signerUrl.protocol !== 'https:' || signerUrl.username || signerUrl.password || signerUrl.search || signerUrl.hash || signerUrl.pathname !== '/') errors.push('IDENTITY_SIGNER_URL must be an HTTPS Worker origin.');
    } catch { errors.push('IDENTITY_SIGNER_URL must be a valid HTTPS Worker origin.'); }
    if (typeof env.IDENTITY_SIGNER_SHARED_SECRET !== 'string' || env.IDENTITY_SIGNER_SHARED_SECRET.length < 32 || /[\r\n]/.test(env.IDENTITY_SIGNER_SHARED_SECRET)) errors.push('IDENTITY_SIGNER_SHARED_SECRET must contain at least 32 protected characters.');
    try {
      const keys = JSON.parse(env.IDENTITY_SIGNING_PUBLIC_KEYS_JSON ?? '');
      if (!keys || typeof keys.activeKid !== 'string' || !Array.isArray(keys.keys) || keys.keys.length < 1 || keys.keys.length > 12) errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain an active key and 1 to 12 public keys.');
    } catch { errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain valid public-only JSON.'); }
  }
  return Object.freeze({ ok: errors.length === 0, errors: Object.freeze(errors) });
}

function validateMetaduskStagingEnvironment(env, nodeVersion, trustedOwnerUid) {
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV !== 'staging') errors.push('Set NODE_ENV=staging for the first-party staging profile.');
  if (env.IDENTITY_AUTHORITY !== 'metadusk') errors.push('IDENTITY_AUTHORITY must be metadusk.');
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') {
    errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true so first-party dependencies must expose health checks.');
  }
  const port = Number(env.PORT ?? 8788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT must be an integer between 1 and 65535.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'container';
  if (!['systemd', 'container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const allowedHosts = networkMode === 'container' ? ['0.0.0.0', '::'] : ['127.0.0.1', '::1'];
  if (!allowedHosts.includes(env.HOST ?? '127.0.0.1')) {
    errors.push(networkMode === 'container'
      ? 'Container profile HOST must bind to 0.0.0.0 or ::.'
      : 'Systemd profile HOST must be loopback (127.0.0.1 or ::1).');
  }
  try {
    const issuer = new URL(env.IDENTITY_ISSUER ?? '');
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) {
      errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL without credentials, query or fragment.');
    }
  } catch {
    errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.');
  }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length) errors.push('IDENTITY_TOKEN_AUDIENCES must contain at least one configured audience.');

  if (env.IDENTITY_STAGING_DURABLE === 'true') {
    const durable = validateDurableStagingEnvironment(env);
    return Object.freeze({ ok: errors.length === 0 && durable.ok, errors: Object.freeze([...errors, ...durable.errors]) });
  }

  if (env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true') {
    errors.push('Use the dedicated ephemeral preview entrypoint for IDENTITY_STAGING_EPHEMERAL_PREVIEW=true.');
  }
  if (env.IDENTITY_PERSISTENCE !== 'postgres') errors.push('First-party Metadusk staging requires IDENTITY_PERSISTENCE=postgres.');
  if (env.IDENTITY_AUTO_MIGRATE !== 'true') errors.push('Metadusk-owned staging persistence requires explicit IDENTITY_AUTO_MIGRATE=true.');
  if ((env.IDENTITY_DATABASE_OWNER ?? 'metadusk') !== 'metadusk') errors.push('Non-durable first-party staging requires IDENTITY_DATABASE_OWNER=metadusk.');
  if (typeof env.DATABASE_URL !== 'string' || !env.DATABASE_URL.trim()) {
    errors.push('DATABASE_URL is required for Metadusk-owned staging persistence.');
  } else {
    try {
      const databaseUrl = new URL(env.DATABASE_URL);
      if (!['postgres:', 'postgresql:'].includes(databaseUrl.protocol) || !databaseUrl.hostname || !databaseUrl.pathname || databaseUrl.pathname === '/') {
        errors.push('DATABASE_URL must be a PostgreSQL connection URL.');
      }
    } catch { errors.push('DATABASE_URL must be a valid PostgreSQL connection URL.'); }
  }
  const mfa = env.IDENTITY_MFA_ENCRYPTION_KEY;
  const decodedMfa = typeof mfa === 'string' ? Buffer.from(mfa, 'base64url') : Buffer.alloc(0);
  if (decodedMfa.length !== 32 || decodedMfa.toString('base64url') !== mfa) {
    errors.push('IDENTITY_MFA_ENCRYPTION_KEY must be a canonical 32-byte base64url key.');
  }
  if (typeof env.IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE !== 'string' || !isAbsolute(env.IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE)) {
    errors.push('IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE must be an absolute protected file path.');
  }
  if (env.IDENTITY_CUSTOMER_PROVIDER_MODULE || env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE ||
      env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE || env.IDENTITY_CUSTOMER_TENANT_ID) {
    errors.push('Metadusk authority cannot load delegated customer identity or metadata adapters.');
  }
  for (const name of [
    'IDENTITY_SIGNING_KEY_PROVIDER_MODULE',
    'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE',
    'IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE',
  ]) validateTrustedModulePath(errors, name, env[name], trustedOwnerUid);
  return Object.freeze({ ok: errors.length === 0, errors: Object.freeze(errors) });
}


function validateFirstPartyProductionEnvironment(env, nodeVersion, trustedOwnerUid) {
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV !== 'production') errors.push('Set NODE_ENV=production for first-party production.');
  if (env.IDENTITY_RUNTIME_PROFILE !== 'first-party-production') errors.push('IDENTITY_RUNTIME_PROFILE must be first-party-production.');
  if (env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'true') errors.push('Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true.');
  const releaseId = env.IDENTITY_PRODUCTION_RELEASE_ID ?? '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(releaseId) || /^(?:replace|inject|placeholder|todo)(?:[-_:]|$)/i.test(releaseId)) errors.push('Production requires a valid, non-placeholder IDENTITY_PRODUCTION_RELEASE_ID.');
  if (env.IDENTITY_AUTHORITY !== 'metadusk') errors.push('First-party production requires IDENTITY_AUTHORITY=metadusk.');
  if (env.IDENTITY_PERSISTENCE !== 'postgres') errors.push('First-party production requires durable PostgreSQL persistence.');
  if (env.IDENTITY_DATABASE_OWNER !== 'customer') errors.push('First-party production requires IDENTITY_DATABASE_OWNER=customer.');
  if (env.IDENTITY_AUTO_MIGRATE !== 'false') errors.push('Customer-owned production migrations require IDENTITY_AUTO_MIGRATE=false.');
  if (env.IDENTITY_STAGING_DURABLE === 'true' || env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true') errors.push('Staging runtime profiles cannot be enabled in first-party production.');
  if (typeof env.IDENTITY_CUSTOMER_DATABASE_URL !== 'string' || !env.IDENTITY_CUSTOMER_DATABASE_URL.trim()) errors.push('IDENTITY_CUSTOMER_DATABASE_URL is required for first-party production.');
  if (typeof env.IDENTITY_POSTGRES_SSL_CA_FILE !== 'string' || !isAbsolute(env.IDENTITY_POSTGRES_SSL_CA_FILE)) errors.push('IDENTITY_POSTGRES_SSL_CA_FILE must be an absolute path to the customer-approved PostgreSQL CA PEM file.');
  if (typeof env.IDENTITY_POSTGRES_SSL_SERVERNAME !== 'string' || env.IDENTITY_POSTGRES_SSL_SERVERNAME.length > 253 || !/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(env.IDENTITY_POSTGRES_SSL_SERVERNAME) || env.IDENTITY_POSTGRES_SSL_SERVERNAME.includes('..')) errors.push('IDENTITY_POSTGRES_SSL_SERVERNAME must be the exact PostgreSQL certificate DNS SAN hostname.');
  else {
    try {
      const url = new URL(env.IDENTITY_CUSTOMER_DATABASE_URL);
      if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname || !url.pathname || url.pathname === '/' || !url.username || !url.password ||
          ['localhost','127.0.0.1','[::1]'].includes(url.hostname) || /replace|inject|placeholder|todo/i.test(url.hostname + url.username + url.password) || url.hostname.includes('.example.')) errors.push('IDENTITY_CUSTOMER_DATABASE_URL must be a remote PostgreSQL URL with protected credentials.');
      for (const option of ['sslmode','sslrootcert','sslcert','sslkey','sslpassword']) {
        if (url.searchParams.has(option)) errors.push('IDENTITY_CUSTOMER_DATABASE_URL must not contain ' + option + '; configure certificate verification through DII PostgreSQL TLS settings.');
      }
    } catch { errors.push('IDENTITY_CUSTOMER_DATABASE_URL must be a valid PostgreSQL URL.'); }
  }
  for (const name of ['DATABASE_URL','IDENTITY_DATABASE_URL']) if (typeof env[name] === 'string' && env[name].trim()) errors.push(name + ' must not be set; use IDENTITY_CUSTOMER_DATABASE_URL.');
  if (env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE !== 'builtin:aws-kms') errors.push('First-party production requires the managed AWS KMS Ed25519 signer (builtin:aws-kms).');
  if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE !== 'builtin:postgres') errors.push('First-party production requires the DII PostgreSQL distributed account-security rate limiter.');
  if (env.IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE !== 'builtin:cloudflare-relay') errors.push('First-party production requires the health-checked Cloudflare email relay.');
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true for every production dependency.');
  if (!env.IDENTITY_KMS_TENANT_ID || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_KMS_TENANT_ID)) errors.push('A valid IDENTITY_KMS_TENANT_ID is required.');
  if (env.IDENTITY_RATE_LIMIT_TENANT_ID !== env.IDENTITY_KMS_TENANT_ID) errors.push('IDENTITY_RATE_LIMIT_TENANT_ID must match IDENTITY_KMS_TENANT_ID.');
  if (!env.IDENTITY_KMS_KEY_NAMESPACE || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_KMS_KEY_NAMESPACE)) errors.push('A valid IDENTITY_KMS_KEY_NAMESPACE is required.');
  for (const name of ['AWS_REGION','IDENTITY_KMS_ACTIVE_KEY_ID','IDENTITY_KMS_NEXT_KEY_ID','IDENTITY_KMS_VERIFY_KEY_IDS']) if (typeof env[name] !== 'string' || !env[name].trim()) errors.push(name + ' is required for the managed AWS KMS signer.');
  // Never let first-party production fall back to the broader EC2 instance profile for KMS signing.
  if (typeof env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN !== 'string' || !/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN)) errors.push('IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN must identify the dedicated DII production KMS workload role.');
  if (env.AWS_EC2_METADATA_DISABLED !== 'true') errors.push('AWS_EC2_METADATA_DISABLED=true is required; first-party production must use explicit DII workload web identity rather than EC2 role fallback.');
  const kmsVerifyKeyIds = String(env.IDENTITY_KMS_VERIFY_KEY_IDS ?? '').split(',').map(v => v.trim()).filter(Boolean);
  if (typeof env.IDENTITY_KMS_ACTIVE_KEY_ID === 'string' && !kmsVerifyKeyIds.includes(env.IDENTITY_KMS_ACTIVE_KEY_ID)) errors.push('IDENTITY_KMS_VERIFY_KEY_IDS must include IDENTITY_KMS_ACTIVE_KEY_ID.');
  if (typeof env.IDENTITY_KMS_NEXT_KEY_ID === 'string' && env.IDENTITY_KMS_NEXT_KEY_ID === env.IDENTITY_KMS_ACTIVE_KEY_ID) errors.push('IDENTITY_KMS_NEXT_KEY_ID must differ from IDENTITY_KMS_ACTIVE_KEY_ID.');
  if (typeof env.IDENTITY_KMS_NEXT_KEY_ID === 'string' && !kmsVerifyKeyIds.includes(env.IDENTITY_KMS_NEXT_KEY_ID)) errors.push('IDENTITY_KMS_VERIFY_KEY_IDS must include IDENTITY_KMS_NEXT_KEY_ID for rotation overlap.');
  const hmac = env.IDENTITY_RATE_LIMIT_HMAC_KEY;
  const decodedHmac = typeof hmac === 'string' ? Buffer.from(hmac, 'base64url') : Buffer.alloc(0);
  if (decodedHmac.length !== 32 || decodedHmac.toString('base64url') !== hmac) errors.push('IDENTITY_RATE_LIMIT_HMAC_KEY must be a canonical 32-byte base64url key.');
  try {
    loadMfaEncryptionKey(env).fill(0);
  } catch { errors.push('A protected canonical 32-byte MFA encryption key or owner-only key file is required.'); }
  if (env.IDENTITY_EMAIL_RELAY_URL !== 'http://dii-email-egress:8080/send') {
    try {
      const relay = new URL(env.IDENTITY_EMAIL_RELAY_URL ?? '');
      if (relay.protocol !== 'https:' || !relay.hostname || relay.pathname !== '/send' || relay.username || relay.password || relay.search || relay.hash) errors.push('IDENTITY_EMAIL_RELAY_URL must be HTTPS or the fixed internal DII email egress endpoint.');
    } catch { errors.push('IDENTITY_EMAIL_RELAY_URL must be a valid HTTPS Cloudflare relay endpoint.'); }
  }
  for (const name of ['IDENTITY_AWS_WORKLOAD_ISSUER','IDENTITY_AWS_WORKLOAD_ACCESS_AUD','IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT','IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL','IDENTITY_AWS_WORKLOAD_KMS_KEY_ID','IDENTITY_AWS_WORKLOAD_KMS_KID','IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON','IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL']) {
    if (typeof env[name] !== 'string' || !env[name].trim()) errors.push(name + ' is required for workload-identity signing.');
  }
  if (typeof env.IDENTITY_AWS_WORKLOAD_ACCESS_AUD === 'string' && !/^[A-Za-z0-9_-]{32,128}$/.test(env.IDENTITY_AWS_WORKLOAD_ACCESS_AUD)) errors.push('IDENTITY_AWS_WORKLOAD_ACCESS_AUD must be a 32 to 128 character base64url audience.');
  if (env.IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL !== 'http://dii-db-egress:8443/oidc/sign' ||
      env.IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL !== 'http://dii-email-egress:8080/access/certs') {
    errors.push('AWS workload signing and Access key URLs must use the dedicated DII internal egress proxies.');
  }
  if (!/^[0-9a-f-]{36}$/i.test(env.IDENTITY_AWS_WORKLOAD_KMS_KEY_ID ?? '') ||
      !/^aws-email-[0-9a-f]{24}$/.test(env.IDENTITY_AWS_WORKLOAD_KMS_KID ?? '')) {
    errors.push('DII workload OIDC KMS key identifiers are invalid.');
  }
  try {
    const jwks = JSON.parse(env.IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON ?? '');
    const key = jwks?.keys?.[0];
    if (!Array.isArray(jwks?.keys) || jwks.keys.length !== 1 || !key ||
        Object.keys(key).some(name => !['kty','crv','x','y','use','alg','kid'].includes(name)) ||
        key.kty !== 'EC' || key.crv !== 'P-384' || key.alg !== 'ES384' || key.use !== 'sig' ||
        key.kid !== env.IDENTITY_AWS_WORKLOAD_KMS_KID ||
        typeof key.x !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(key.x) ||
        typeof key.y !== 'string' || !/^[A-Za-z0-9_-]{64}$/.test(key.y)) {
      errors.push('IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON must contain the matching public-only ES384 workload key.');
    }
  } catch { errors.push('IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON must contain valid public-only JWKS JSON.'); }
  let workloadIssuer = null;
  if (env.IDENTITY_AWS_WORKLOAD_ISSUER) {
    try { workloadIssuer = new URL(env.IDENTITY_AWS_WORKLOAD_ISSUER); if (workloadIssuer.protocol !== 'https:' || !workloadIssuer.hostname || /^(replace|inject|placeholder|todo)(?:[-.]|$)/i.test(workloadIssuer.hostname) || workloadIssuer.hostname === 'trademate.cfd' || workloadIssuer.hostname.endsWith('.trademate.cfd') || workloadIssuer.username || workloadIssuer.password || workloadIssuer.pathname !== '/aws-email-oidc' || workloadIssuer.search || workloadIssuer.hash) errors.push('IDENTITY_AWS_WORKLOAD_ISSUER must use a configured, non-placeholder first-party HTTPS OIDC issuer, not a TradeMate customer issuer.'); }
    catch { errors.push('IDENTITY_AWS_WORKLOAD_ISSUER must be a valid HTTPS URL.'); }
  }
  if (env.IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT) {
    try { const u = new URL(env.IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT); if (u.protocol !== 'https:' || !u.hostname || /^(replace|inject|placeholder|todo)(?:[-.]|$)/i.test(u.hostname) || u.hostname === 'trademate.cfd' || u.hostname.endsWith('.trademate.cfd') || u.username || u.password || u.pathname !== '/aws-email-oidc/token' || u.search || u.hash) errors.push('IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT must use a configured, non-placeholder first-party HTTPS token endpoint, not a TradeMate customer endpoint.'); }
    catch { errors.push('IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT must be a valid HTTPS URL.'); }
  }
  if (env.AWS_REGION !== 'eu-north-1' || env.AWS_USE_DUALSTACK_ENDPOINT !== 'true') errors.push('DII production workload signing must use eu-north-1 dual-stack AWS endpoints.');
  if (env.IDENTITY_CUSTOMER_PROVIDER_MODULE || env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE || env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE || env.IDENTITY_CUSTOMER_TENANT_ID) errors.push('First-party production cannot load delegated customer identity or metadata authority adapters.');
  for (const name of ['IDENTITY_SIGNING_KEY_PROVIDER_MODULE','IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE','IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE']) validateTrustedModulePath(errors,name,env[name],trustedOwnerUid);
  const port = Number(env.PORT ?? 8788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT must be an integer between 1 and 65535.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'container';
  if (!['systemd','container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const hosts = networkMode === 'container' ? ['0.0.0.0','::'] : ['127.0.0.1','::1'];
  if (!hosts.includes(env.HOST ?? (networkMode === 'container' ? '0.0.0.0' : '127.0.0.1')) ) errors.push('HOST is incompatible with the selected production network mode.');
  try { const issuer = new URL(env.IDENTITY_ISSUER ?? ''); if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL.'); }
  catch { errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.'); }
  if (!String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(v=>v.trim()).filter(Boolean).length) errors.push('IDENTITY_TOKEN_AUDIENCES must contain at least one configured audience.');
  return Object.freeze({ok:errors.length===0,errors:Object.freeze(errors)});
}

function validateFirstPartyStandaloneEnvironment(env, nodeVersion, trustedOwnerUid) {
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV !== 'production') errors.push('Set NODE_ENV=production for first-party standalone.');
  if (env.IDENTITY_RUNTIME_PROFILE !== 'first-party-standalone') errors.push('IDENTITY_RUNTIME_PROFILE must be first-party-standalone.');
  if (env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'true') errors.push('Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true.');
  const releaseId = env.IDENTITY_PRODUCTION_RELEASE_ID ?? '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(releaseId) || /^(?:replace|inject|placeholder|todo)(?:[-_:]|$)/i.test(releaseId)) {
    errors.push('Production requires a valid, non-placeholder IDENTITY_PRODUCTION_RELEASE_ID.');
  }
  if (env.IDENTITY_AUTHORITY !== 'metadusk') errors.push('First-party standalone requires IDENTITY_AUTHORITY=metadusk.');
  if (env.IDENTITY_PERSISTENCE !== 'state-authority') errors.push('First-party standalone requires IDENTITY_PERSISTENCE=state-authority.');
  if (env.IDENTITY_DATABASE_OWNER !== undefined) errors.push('IDENTITY_DATABASE_OWNER must not be set for first-party standalone.');
  if (env.IDENTITY_AUTO_MIGRATE === 'true') errors.push('Automatic migrations are forbidden in first-party standalone.');
  for (const name of ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL']) {
    if (typeof env[name] === 'string' && env[name].trim()) errors.push(name + ' must not be configured in first-party standalone.');
  }
  for (const name of ['IDENTITY_CUSTOMER_PROVIDER_MODULE','IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE',
    'IDENTITY_CUSTOMER_METADATA_STORE_MODULE','IDENTITY_CUSTOMER_TENANT_ID']) {
    if (env[name]) errors.push(name + ' is forbidden in first-party standalone.');
  }
  const expectedStateAuthority = 'https://metadusk-dii-edge.metadusk.workers.dev';
  if (env.IDENTITY_DII_STATE_AUTHORITY_URL !== expectedStateAuthority) {
    errors.push('IDENTITY_DII_STATE_AUTHORITY_URL must use the dedicated DII edge origin.');
  }
  if (typeof env.IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE !== 'string' ||
      !isAbsolute(env.IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE) ||
      env.IDENTITY_DII_STATE_AUTHORITY_TOKEN !== undefined) {
    errors.push('First-party standalone requires an absolute protected State Authority token file and no environment token.');
  }
  if (!env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_DII_STATE_AUTHORITY_TENANT_ID)) {
    errors.push('A valid IDENTITY_DII_STATE_AUTHORITY_TENANT_ID is required.');
  }
  if (!env.IDENTITY_MAS_AUTHORITY_ID ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_MAS_AUTHORITY_ID)) {
    errors.push('A valid IDENTITY_MAS_AUTHORITY_ID is required.');
  }
  if (env.IDENTITY_MAS_REGISTRATION_ENABLED !== 'true' ||
      env.IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE !== 'builtin:dii-state-authority') {
    errors.push('First-party standalone requires the built-in DII State Authority MAS registration runtime.');
  }
  if (env.IDENTITY_MAS_AUTHORIZATION_ENABLED !== 'true') errors.push('First-party standalone requires the DII MAS authorization listener.');
  const masAuthenticationModule = env.IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE;
  if (masAuthenticationModule === 'builtin:mas-package') {
    // Resolved by Node from the image's installed private MAS package.
  } else if (typeof masAuthenticationModule === 'string' && masAuthenticationModule.startsWith('builtin:')) {
    errors.push('IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE selects an unsupported built-in runtime.');
  } else {
    validateTrustedModulePath(
      errors, 'IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE',
      masAuthenticationModule, trustedOwnerUid,
    );
  }
  for (const [name, value] of [
    ['IDENTITY_MAS_REGISTRATION_TRUST_MODULE', env.IDENTITY_MAS_REGISTRATION_TRUST_MODULE],
    ['IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE', env.IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE],
  ]) {
    if (typeof value === 'string' && value.startsWith('builtin:')) {
      errors.push(name + ' must point to an approved absolute trusted module path.');
    } else {
      validateTrustedModulePath(errors, name, value, trustedOwnerUid);
    }
  }
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true for every production dependency.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'container';
  if (!['systemd','container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const allowedHosts = networkMode === 'container' ? ['0.0.0.0','::'] : ['127.0.0.1','::1'];
  for (const [name, portValue, hostValue] of [
    ['DII HTTP', env.PORT ?? '8788', env.HOST ?? (networkMode === 'container' ? '0.0.0.0' : '127.0.0.1')],
    ['MAS registration', env.IDENTITY_MAS_REGISTRATION_PORT, env.IDENTITY_MAS_REGISTRATION_HOST],
    ['MAS authorization', env.IDENTITY_MAS_AUTHORIZATION_PORT, env.IDENTITY_MAS_AUTHORIZATION_HOST],
  ]) {
    const port = Number(portValue);
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push(name + ' listener requires a valid port.');
    if (!allowedHosts.includes(hostValue)) errors.push(name + ' listener host is incompatible with the selected network mode.');
  }
  return Object.freeze({ ok: errors.length === 0, errors: Object.freeze(errors) });
}

export function validateSelfHostedEnvironment(env = process.env, nodeVersion = process.versions.node, trustedOwnerUid = 0) {
  if (env.IDENTITY_RUNTIME_PROFILE === 'first-party-standalone') return validateFirstPartyStandaloneEnvironment(env, nodeVersion, trustedOwnerUid);
  if (env.IDENTITY_RUNTIME_PROFILE === 'delegated-production') {
    return validateDelegatedProductionEnvironment(env, nodeVersion, trustedOwnerUid);
  }
  if (env.IDENTITY_RUNTIME_PROFILE === 'first-party-production' || env.IDENTITY_RUNTIME_PROFILE === 'standalone') {
    return Object.freeze({ ok: false, errors: Object.freeze(['This legacy runtime profile is retired; use first-party-standalone or a qualified delegated-production profile.']) });
  }
  if (env.IDENTITY_AUTHORITY === 'metadusk') {
    return validateMetaduskStagingEnvironment(env, nodeVersion, trustedOwnerUid);
  }
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  if (env.NODE_ENV === 'production') errors.push('Production startup remains release-gated.');
  if (env.NODE_ENV !== 'staging') errors.push('Set NODE_ENV=staging for the self-hosted staging profile.');
  if (!env.IDENTITY_CUSTOMER_TENANT_ID || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_CUSTOMER_TENANT_ID)) {
    errors.push('A valid IDENTITY_CUSTOMER_TENANT_ID is required.');
  }
  if (env.IDENTITY_PERSISTENCE !== 'memory') errors.push('Delegated self-hosted mode requires IDENTITY_PERSISTENCE=memory; customer-owned adapters hold durable identity data.');
  if (env.IDENTITY_AUTO_MIGRATE === 'true') errors.push('Automatic PostgreSQL migrations are not part of the self-hosted customer-provider profile.');
  if (env.IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK !== 'true') errors.push('Set IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true so every external dependency must expose a health check.');
  const port = Number(env.PORT ?? 8788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT must be an integer between 1 and 65535.');
  const networkMode = env.IDENTITY_SELF_HOSTED_NETWORK_MODE ?? 'systemd';
  if (!['systemd', 'container'].includes(networkMode)) errors.push('IDENTITY_SELF_HOSTED_NETWORK_MODE must be systemd or container.');
  const allowedHosts = networkMode === 'container' ? ['0.0.0.0', '::'] : ['127.0.0.1', '::1'];
  if (!allowedHosts.includes(env.HOST ?? '127.0.0.1')) {
    errors.push(networkMode === 'container'
      ? 'Container profile HOST must bind to 0.0.0.0 or ::.'
      : 'Systemd profile HOST must be loopback (127.0.0.1 or ::1).');
  }
  try {
    const issuer = new URL(env.IDENTITY_ISSUER ?? '');
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) {
      errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL without credentials, query or fragment.');
    }
  } catch {
    errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.');
  }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length) errors.push('IDENTITY_TOKEN_AUDIENCES must contain at least one configured audience.');
  const configuredAuthModules = AUTH_MODULE_ENV_VARS.filter(name => typeof env[name] === 'string' && env[name].trim());
  if (configuredAuthModules.length !== 1) {
    errors.push('Configure exactly one customer authentication module: IDENTITY_CUSTOMER_PROVIDER_MODULE or IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE.');
  }
  for (const name of [...REQUIRED_MODULE_ENV_VARS, ...configuredAuthModules]) {
    const value = env[name];
    if (typeof value !== 'string' || !value.trim()) {
      errors.push(name + ' must point to a trusted provider module.');
      continue;
    }
    if (!isAbsolute(value)) {
      errors.push(name + ' must use an absolute path in the self-hosted profile.');
      continue;
    }
    try {
      const modulePath = resolve(value);
      accessSync(modulePath, constants.R_OK);
      const linkStat = lstatSync(modulePath);
      const stat = statSync(modulePath);
      if (linkStat.isSymbolicLink() || !stat.isFile()) errors.push(name + ' must point directly to a regular file, not a symbolic link.');
      else if (stat.uid !== trustedOwnerUid && stat.uid !== 0) errors.push(name + ' must be owned by root or the trusted deployment account.');
      else if ((stat.mode & 0o022) !== 0) errors.push(name + ' must not be group-writable or world-writable.');
      let directory = dirname(modulePath);
      while (true) {
        const directoryStat = statSync(directory);
        if (directoryStat.uid !== trustedOwnerUid && directoryStat.uid !== 0) {
          errors.push(name + ' must be stored under directories owned by the trusted deployment account.');
          break;
        }
        if ((directoryStat.mode & 0o022) !== 0) {
          errors.push(name + ' must be stored under directories that are not group-writable or world-writable.');
          break;
        }
        const parent = dirname(directory);
        if (parent === directory) break;
        directory = parent;
      }
    } catch {
      errors.push(name + ' does not point to a readable provider module.');
    }
  }
  return Object.freeze({ ok: errors.length === 0, errors: Object.freeze(errors) });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const result = validateSelfHostedEnvironment();
  if (!result.ok) {
    process.stderr.write('Self-hosted preflight failed:\n' + result.errors.map(error => '- ' + error).join('\n') + '\n');
    process.exitCode = 1;
  } else {
    process.stdout.write('Self-hosted staging preflight passed. No provider modules were executed.\n');
  }
}
