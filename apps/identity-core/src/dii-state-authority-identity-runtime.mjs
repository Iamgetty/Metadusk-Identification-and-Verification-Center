import { loadDiiStateAuthorityToken, assertDedicatedDiiStateAuthorityEndpoint } from './dii-state-authority-credentials.mjs';
import { createDiiIdentityStateAuthorityClient } from './dii-identity-state-authority-client.mjs';
import { DiiStateAuthorityIdentityRepository } from './dii-state-authority-identity-repository.mjs';

function required(env, name, max = 4096) {
  const value = env[name];
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new Error(name + ' is required for the DII State Authority identity runtime.');
  }
  return value;
}

/**
 * Creates the first-party DII identity repository using only the dedicated
 * durable State Authority. Registration and email authentication remain
 * explicitly unavailable until the MAS integration contract supports them.
 */
export function createDiiStateAuthorityIdentityRuntime({
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const endpoint = assertDedicatedDiiStateAuthorityEndpoint(required(env, 'IDENTITY_DII_STATE_AUTHORITY_URL', 2048), env);
  const serviceToken = loadDiiStateAuthorityToken(env);
  const tenantId = required(env, 'IDENTITY_DII_STATE_AUTHORITY_TENANT_ID', 128);
  const authority = createDiiIdentityStateAuthorityClient({
    endpoint,
    serviceToken,
    fetchImpl,
    ...(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS
      ? { timeoutMs: Number(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS) }
      : {}),
  });
  const identityRepository = new DiiStateAuthorityIdentityRepository({ authority, tenantId });
  return Object.freeze({
    authority,
    identityRepository,
    healthCheck: () => identityRepository.healthCheck(),
  });
}

export default createDiiStateAuthorityIdentityRuntime;
