import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';

/**
 * Optional DII metadata adapter for the MCS-owned MIS service.
 * MIS owns durable storage and tenant isolation; DII retains identity policy.
 * This adapter has no local cache, database, queue or memory fallback. It
 * rejects password/secret verifiers and private/authentication material; DII
 * cannot claim full parity until a separate approved secret provider is wired.
 *
 * MIS must implement the versioned DII metadata HTTP contract:
 * POST /v1/metadata/{group}/{method} and GET /health/ready.
 */
const FORBIDDEN_SECRET_FIELDS = new Set([
  'password', 'passwordHash', 'password_hash', 'secret', 'secretHash', 'secret_hash',
  'clientSecret', 'client_secret', 'mfaSecret', 'mfa_secret', 'recoverySecret',
  'recovery_secret', 'privateKey', 'private_key', 'accessToken', 'refreshToken',
]);

function assertNoCredentialMaterial(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) throw new TypeError('MIS metadata payload must be acyclic.');
  seen.add(value);
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_SECRET_FIELDS.has(key)) {
      throw new Error('MIS cannot store authentication secrets or credential verifiers. Configure a separate approved secret provider.');
    }
    assertNoCredentialMaterial(child, seen);
  }
  seen.delete(value);
}

export function createMisCustomerMetadataStore({
  tenantId,
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const endpoint = env.IDENTITY_MIS_API_URL;
  const token = env.IDENTITY_MIS_API_TOKEN;
  if (typeof endpoint !== 'string' || !endpoint.trim()) {
    throw new TypeError('IDENTITY_MIS_API_URL is required when MIS storage is selected.');
  }
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096 || /[\r\n]/.test(token)) {
    throw new TypeError('IDENTITY_MIS_API_TOKEN must be supplied by the secret manager.');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('A Fetch-compatible transport is required.');
  const guardedFetch = async (url, options = {}) => {
    if (typeof options.body === 'string') {
      let payload;
      try { payload = JSON.parse(options.body); }
      catch { throw new Error('MIS metadata request body must be valid JSON.'); }
      assertNoCredentialMaterial(payload);
    }
    return fetchImpl(url, options);
  };
  const remote = createRemoteCustomerMetadataStore({
    tenantId,
    env: {
      ...env,
      IDENTITY_CUSTOMER_METADATA_API_URL: endpoint,
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: token,
    },
    fetchImpl: guardedFetch,
  });
  const provider = { ...remote };
  for (const group of ['applications', 'organisations', 'serviceIdentities', 'federation', 'oauthState']) {
    provider[group] = Object.fromEntries(Object.entries(remote[group]).map(([method, operation]) => [
      method,
      (...args) => {
        assertNoCredentialMaterial(args);
        return operation(...args);
      },
    ]));
    Object.freeze(provider[group]);
  }
  return Object.freeze(provider);
}

export default createMisCustomerMetadataStore;
