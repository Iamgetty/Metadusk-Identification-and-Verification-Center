import { Buffer } from 'node:buffer';
import { accessSync, constants, lstatSync, statSync } from 'node:fs';
import { validateDurableStagingEnvironment } from '../src/staging-durability.mjs';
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
  if (env.IDENTITY_RUNTIME_PROFILE !== 'delegated-production') errors.push('IDENTITY_RUNTIME_PROFILE must be delegated-production.');
  if (env.IDENTITY_AUTHORITY !== 'customer') errors.push('Delegated production requires IDENTITY_AUTHORITY=customer.');
  if (env.IDENTITY_PERSISTENCE !== 'memory') errors.push('Delegated production requires IDENTITY_PERSISTENCE=memory; durable state belongs to customer providers.');
  if (env.IDENTITY_AUTO_MIGRATE === 'true') errors.push('Automatic migrations are forbidden in delegated production.');
  if (env.IDENTITY_STAGING_DURABLE === 'true' || env.IDENTITY_STAGING_EPHEMERAL_PREVIEW === 'true') errors.push('Staging runtime profiles cannot be enabled in delegated production.');
  const hasOidcProvider = typeof env.IDENTITY_CUSTOMER_PROVIDER_MODULE === 'string' && env.IDENTITY_CUSTOMER_PROVIDER_MODULE.trim() !== '';
  const hasDatabaseAuthProvider = typeof env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE === 'string' && env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE.trim() !== '';
  if (hasOidcProvider === hasDatabaseAuthProvider) errors.push('Configure exactly one customer authentication provider: OIDC or the customer database-auth adapter.');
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
  const tradeMateDatabaseMode =
    typeof env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE === 'string' &&
    /(?:^|\\/)adapters\\/trademate-customer-database-auth\\.mjs$/.test(env.IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE) &&
    typeof env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE === 'string' &&
    /(?:^|\\/)src\\/trademate-postgres-metadata-store\\.mjs$/.test(env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE) &&
    typeof env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'string' &&
    /(?:^|\\/)src\\/trademate-postgres-rate-limiter\\.mjs$/.test(env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE);
  if (hasDatabaseAuthProvider && !tradeMateDatabaseMode) errors.push('Delegated database authentication is restricted to the reviewed TradeMate customer adapter.');
  if (tradeMateDatabaseMode) {
    if (hasOidcProvider) errors.push('TradeMate database authentication cannot be combined with the OIDC provider.');
    if (env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE !== '/app/src/trademate-postgres-metadata-store.mjs') errors.push('TradeMate database authentication requires the reviewed TradeMate PostgreSQL metadata adapter.');
    if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE !== '/app/src/trademate-postgres-rate-limiter.mjs') errors.push('TradeMate database authentication requires the reviewed TradeMate PostgreSQL rate-limiter adapter.');
    let tradeMateDatabaseUrl;
    try {
      tradeMateDatabaseUrl = new URL(env.TRADEMATE_IDENTITY_DATABASE_URL ?? '');
      if (!['postgres:', 'postgresql:'].includes(tradeMateDatabaseUrl.protocol) || !tradeMateDatabaseUrl.hostname || !tradeMateDatabaseUrl.pathname || tradeMateDatabaseUrl.pathname === '/') {
        errors.push('TRADEMATE_IDENTITY_DATABASE_URL must be the customer-owned PostgreSQL URL.');
      }
    } catch { errors.push('TRADEMATE_IDENTITY_DATABASE_URL must be the customer-owned PostgreSQL URL.'); }
    if (env.TRADEMATE_IDENTITY_PGSSLMODE !== 'verify-full') errors.push('TradeMate PostgreSQL access requires TRADEMATE_IDENTITY_PGSSLMODE=verify-full.');
    if (typeof env.TRADEMATE_IDENTITY_PGSSLROOTCERT !== 'string' || !isAbsolute(env.TRADEMATE_IDENTITY_PGSSLROOTCERT)) errors.push('TRADEMATE_IDENTITY_PGSSLROOTCERT must be an absolute customer CA certificate path.');
    if (typeof env.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY !== 'string' || !/^[0-9a-f]{64}$/i.test(env.IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY)) errors.push('IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY must be a 32-byte hexadecimal key.');
    const rateKey = env.TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY;
    const decodedRateKey = typeof rateKey === 'string' ? Buffer.from(rateKey, 'base64url') : Buffer.alloc(0);
    if (decodedRateKey.length !== 32 || decodedRateKey.toString('base64url') !== rateKey) errors.push('TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY must be a canonical 32-byte base64url key.');
  } else if (typeof env.TRADEMATE_IDENTITY_DATABASE_URL === 'string' && env.TRADEMATE_IDENTITY_DATABASE_URL.trim()) {
    errors.push('TRADEMATE_IDENTITY_DATABASE_URL is allowed only with the reviewed TradeMate customer adapter set.');
  }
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
  validateTrustedModulePath(errors, 'IDENTITY_CUSTOMER_METADATA_STORE_MODULE', env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE, trustedOwnerUid, ['builtin:remote-http']);
  validateTrustedModulePath(errors, 'IDENTITY_SIGNING_KEY_PROVIDER_MODULE', env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE, trustedOwnerUid, ['builtin:cloudflare-remote', 'builtin:aws-kms']);
  validateTrustedModulePath(errors, 'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE', env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE, trustedOwnerUid, ['builtin:redis']);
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
  if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === 'builtin:redis') {
    if (env.IDENTITY_RATE_LIMIT_TENANT_ID !== env.IDENTITY_CUSTOMER_TENANT_ID) errors.push('IDENTITY_RATE_LIMIT_TENANT_ID must exactly match IDENTITY_CUSTOMER_TENANT_ID.');
    try {
      const redisUrl = new URL(env.IDENTITY_RATE_LIMIT_REDIS_URL ?? '');
      if (!['redis:', 'rediss:'].includes(redisUrl.protocol) || !redisUrl.hostname) errors.push('IDENTITY_RATE_LIMIT_REDIS_URL must be a valid Redis URL.');
      else if (redisUrl.protocol !== 'rediss:' && !['localhost', '127.0.0.1', '[::1]'].includes(redisUrl.hostname)) errors.push('Remote Redis rate-limit endpoints must use rediss:// TLS.');
    } catch { errors.push('IDENTITY_RATE_LIMIT_REDIS_URL must be a valid Redis URL.'); }
    const hmac = env.IDENTITY_RATE_LIMIT_HMAC_KEY;
    const decodedHmac = typeof hmac === 'string' ? Buffer.from(hmac, 'base64url') : Buffer.alloc(0);
    if (decodedHmac.length !== 32 || decodedHmac.toString('base64url') !== hmac) errors.push('IDENTITY_RATE_LIMIT_HMAC_KEY must be a canonical 32-byte base64url key.');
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

export function validateSelfHostedEnvironment(env = process.env, nodeVersion = process.versions.node, trustedOwnerUid = 0) {
  if (env.IDENTITY_RUNTIME_PROFILE === 'delegated-production') {
    return validateDelegatedProductionEnvironment(env, nodeVersion, trustedOwnerUid);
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
