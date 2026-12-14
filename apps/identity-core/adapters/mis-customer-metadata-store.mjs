import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';

/**
 * Optional DII metadata adapter for the MCS-owned MIS service.
 * MIS owns durable storage and tenant isolation; DII retains identity policy.
 * This adapter has no local cache, database, queue or memory fallback.
 *
 * MIS must implement the versioned DII metadata HTTP contract:
 * POST /v1/metadata/{group}/{method} and GET /health/ready.
 */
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
  const provider = createRemoteCustomerMetadataStore({
    tenantId,
    env: {
      ...env,
      IDENTITY_CUSTOMER_METADATA_API_URL: endpoint,
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: token,
    },
    fetchImpl,
  });
  return provider;
}

export default createMisCustomerMetadataStore;
