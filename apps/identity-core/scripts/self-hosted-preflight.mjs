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

function validateTrustedModulePath(errors, name, value, trustedOwnerUid) {
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(name + ' must point to a trusted provider module.');
    return;
  }
  if (value.startsWith('builtin:')) return;
  if (value === 'builtin:oidc' && name === 'IDENTITY_CUSTOMER_PROVIDER_MODULE') return;
  if (!isAbsolute(value)) {
    errors.push(name + ' must use an absolute path in the delegated self-hosted profile, or builtin:oidc for customer OIDC.');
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

function isPlaceholder(value) {
  return typeof value !== 'string' || !value.trim() || /^(?:replace|inject|change[-_ ]?me|placeholder|todo)(?:[-_:]|$)/i.test(value.trim()) || /\.example\.(?:com|net|org|test)$/i.test(value.trim());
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
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash || isPlaceholder(issuer.hostname)) {
      errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL without credentials, query or fragment.');
    }
  } catch {
    errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.');
  }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length || audiences.some(isPlaceholder)) errors.push('IDENTITY_TOKEN_AUDIENCES must contain real, non-placeholder audience values.');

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

export function validateSelfHostedEnvironment(env = process.env, nodeVersion = process.versions.node, trustedOwnerUid = 0, options = {}) {
  if (env.IDENTITY_AUTHORITY === 'metadusk') {
    return validateMetaduskStagingEnvironment(env, nodeVersion, trustedOwnerUid);
  }
  const errors = [];
  const major = Number(String(nodeVersion).split('.')[0]);
  if (!Number.isInteger(major) || major < 24) errors.push('Node.js 24 or later is required.');
  const production = env.NODE_ENV === 'production';
  if (!production && env.NODE_ENV !== 'staging') errors.push('Set NODE_ENV=staging or production.');
  if (production) {
    if (options.allowUnapprovedQualification !== true) {
      if (env.IDENTITY_PRODUCTION_RELEASE_APPROVED !== 'true') errors.push('Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true.');
      if (isPlaceholder(env.IDENTITY_PRODUCTION_RELEASE_ID)) errors.push('Production release ID must not be a placeholder.');
      if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(env.IDENTITY_PRODUCTION_RELEASE_ID ?? '')) errors.push('Production requires a valid IDENTITY_PRODUCTION_RELEASE_ID.');
    }
    if (env.IDENTITY_AUTHORITY === 'metadusk') errors.push('Production delegated profile cannot use first-party Metadusk identity authority.');
    for (const name of ['DATABASE_URL','IDENTITY_DATABASE_URL','IDENTITY_CUSTOMER_DATABASE_URL','TRADEMATE_IDENTITY_DATABASE_URL']) {
      if (env[name]) errors.push('Database-free production must not configure ' + name + '.');
    }
  }
  if (!env.IDENTITY_CUSTOMER_TENANT_ID || isPlaceholder(env.IDENTITY_CUSTOMER_TENANT_ID) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.IDENTITY_CUSTOMER_TENANT_ID)) {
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
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash || isPlaceholder(issuer.hostname)) {
      errors.push('IDENTITY_ISSUER must be a canonical HTTPS URL without credentials, query or fragment.');
    }
  } catch {
    errors.push('IDENTITY_ISSUER must be a valid HTTPS URL.');
  }
  const audiences = String(env.IDENTITY_TOKEN_AUDIENCES ?? '').split(',').map(value => value.trim()).filter(Boolean);
  if (!audiences.length || audiences.some(isPlaceholder)) errors.push('IDENTITY_TOKEN_AUDIENCES must contain real, non-placeholder audience values.');
  const requireHttpsUrl = (name, value, originOnly = false) => {
    try {
      const url = new URL(value ?? '');
      if (url.protocol !== 'https:' || url.username || url.password || url.hash || isPlaceholder(url.hostname) ||
          (originOnly && (url.pathname !== '/' || url.search))) errors.push(name + ' must be a valid, non-placeholder HTTPS ' + (originOnly ? 'origin.' : 'URL.'));
    } catch { errors.push(name + ' must be a valid HTTPS URL.'); }
  };
  const requireSecret = (name, value, minimum = 32) => {
    if (typeof value !== 'string' || value.length < minimum || value.length > 4096 || isPlaceholder(value)) errors.push(name + ' must be a real value injected from the approved secret manager.');
  };
  if (env.IDENTITY_CUSTOMER_PROVIDER_MODULE === 'builtin:oidc') {
    requireHttpsUrl('IDENTITY_OIDC_ISSUER', env.IDENTITY_OIDC_ISSUER);
    requireHttpsUrl('IDENTITY_OIDC_REDIRECT_URI', env.IDENTITY_OIDC_REDIRECT_URI);
    if (typeof env.IDENTITY_OIDC_CLIENT_ID !== 'string' || !env.IDENTITY_OIDC_CLIENT_ID || env.IDENTITY_OIDC_CLIENT_ID.length > 256 || isPlaceholder(env.IDENTITY_OIDC_CLIENT_ID)) errors.push('IDENTITY_OIDC_CLIENT_ID is required.');
    requireSecret('IDENTITY_OIDC_CLIENT_SECRET', env.IDENTITY_OIDC_CLIENT_SECRET, 1);
    const key = env.IDENTITY_OIDC_SESSION_ENCRYPTION_KEY;
    const decoded = typeof key === 'string' ? Buffer.from(key, 'base64url') : Buffer.alloc(0);
    if (decoded.length !== 32 || decoded.toString('base64url') !== key) errors.push('IDENTITY_OIDC_SESSION_ENCRYPTION_KEY must be a canonical 32-byte base64url key.');
    decoded.fill(0);
  }
  if (env.IDENTITY_CUSTOMER_METADATA_STORE_MODULE === '/app/adapters/http-customer-metadata-store.mjs') {
    requireHttpsUrl('IDENTITY_CUSTOMER_METADATA_API_URL', env.IDENTITY_CUSTOMER_METADATA_API_URL, true);
    requireSecret('IDENTITY_CUSTOMER_METADATA_API_TOKEN', env.IDENTITY_CUSTOMER_METADATA_API_TOKEN);
  }
  if (env.IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE === '/app/adapters/http-distributed-rate-limiter.mjs') {
    requireHttpsUrl('IDENTITY_DISTRIBUTED_RATE_LIMITER_URL', env.IDENTITY_DISTRIBUTED_RATE_LIMITER_URL);
    requireSecret('IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN', env.IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN);
  }
  if (env.IDENTITY_SIGNING_KEY_PROVIDER_MODULE === 'builtin:cloudflare-remote') {
    requireHttpsUrl('IDENTITY_SIGNER_URL', env.IDENTITY_SIGNER_URL, true);
    requireSecret('IDENTITY_SIGNER_SHARED_SECRET', env.IDENTITY_SIGNER_SHARED_SECRET);
    if (typeof env.IDENTITY_SIGNING_PUBLIC_KEYS_JSON !== 'string' || env.IDENTITY_SIGNING_PUBLIC_KEYS_JSON.length > 5000) {
      errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain the bounded public signing-key set.');
    } else {
      try {
        const publicKeys = JSON.parse(env.IDENTITY_SIGNING_PUBLIC_KEYS_JSON);
        if (!publicKeys || typeof publicKeys !== 'object' || isPlaceholder(publicKeys.activeKid) ||
            !Array.isArray(publicKeys.keys) || publicKeys.keys.length < 1 || publicKeys.keys.length > 12 ||
            !publicKeys.keys.some(key => key?.kid === publicKeys.activeKid) ||
            publicKeys.keys.some(key => isPlaceholder(key?.kid) || isPlaceholder(key?.publicJwk?.x))) {
          errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain a real active public signing key and a bounded key set.');
        }
      } catch {
        errors.push('IDENTITY_SIGNING_PUBLIC_KEYS_JSON must contain valid public-key JSON.');
      }
    }
  }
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
    if (value === 'builtin:oidc' && name === 'IDENTITY_CUSTOMER_PROVIDER_MODULE') continue;
    if (value === 'builtin:cloudflare-remote' && name === 'IDENTITY_SIGNING_KEY_PROVIDER_MODULE') continue;
    if (!isAbsolute(value)) {
      errors.push(name + ' must use an absolute path in the self-hosted profile, or builtin:oidc for customer OIDC.');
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
