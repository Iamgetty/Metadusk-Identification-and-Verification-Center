import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';

const FORBIDDEN_FIELDS = new Set([
  'password', 'passwordHash', 'password_hash', 'secret', 'secretHash', 'secret_hash',
  'clientSecret', 'client_secret', 'clientSecretHash', 'client_secret_hash',
  'serviceSecret', 'service_secret', 'mfaSecret', 'mfa_secret',
  'recoverySecret', 'recovery_secret', 'privateKey', 'private_key',
  'accessToken', 'access_token', 'refreshToken', 'refresh_token',
]);

function assertMetadataOnly(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) throw new TypeError('MIS metadata payload must be acyclic.');
  seen.add(value);
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_FIELDS.has(key)) {
      throw new Error('MIS metadata socket rejects authentication secrets and credential verifiers.');
    }
    assertMetadataOnly(child, seen);
  }
  seen.delete(value);
}

/**
 * DII's stable MIS plug-in socket.
 *
 * MIS owns metadata persistence and tenant isolation. DII continues to own
 * identity policy and authentication. No local cache, queue or fallback exists.
 * The MIS API must implement the versioned DII metadata transport contract.
 */
export function createCustomerMetadataStore({ tenantId, env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const endpoint = env.IDENTITY_MIS_API_URL;
  const token = env.IDENTITY_MIS_API_TOKEN;
  if (typeof endpoint !== 'string' || !endpoint.trim()) {
    throw new TypeError('IDENTITY_MIS_API_URL is required for the MIS metadata socket.');
  }
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096 || /[\\r\\n]/.test(token)) {
    throw new TypeError('IDENTITY_MIS_API_TOKEN must be injected by the deployment secret manager.');
  }
  const guardedFetch = async (url, options = {}) => {
    if (typeof options.body === 'string') {
      let payload;
      try { payload = JSON.parse(options.body); }
      catch { throw new Error('MIS metadata socket requires valid JSON requests.'); }
      assertMetadataOnly(payload);
    }
    return fetchImpl(url, options);
  };
  return createRemoteCustomerMetadataStore({
    tenantId,
    fetchImpl: guardedFetch,
    env: {
      ...env,
      IDENTITY_CUSTOMER_METADATA_API_URL: endpoint,
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: token,
    },
  });
}

export default createCustomerMetadataStore;
