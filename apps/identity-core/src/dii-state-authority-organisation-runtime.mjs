import { loadDiiStateAuthorityToken, assertDedicatedDiiStateAuthorityEndpoint } from './dii-state-authority-credentials.mjs';
import { createDiiIdentityStateAuthorityClient } from './dii-identity-state-authority-client.mjs';
import { DiiStateAuthorityOrganisationRegistry } from './dii-state-authority-organisation-registry.mjs';

function required(env,name,max=4096) {
  const value=env[name];
  if(typeof value!=='string'||value.length===0||value.length>max||value.trim()!==value) {
    throw new Error(name+' is required for the DII State Authority organisation runtime.');
  }
  return value;
}

/**
 * Compose the durable organisation registry against the dedicated DII State
 * Authority origin. This factory never creates a local or database fallback.
 */
export function createDiiStateAuthorityOrganisationRuntime({env=process.env,fetchImpl=globalThis.fetch}={}) {
  const endpoint=assertDedicatedDiiStateAuthorityEndpoint(required(env,'IDENTITY_DII_STATE_AUTHORITY_URL',2048),env);
  const serviceToken=required(env,'IDENTITY_DII_STATE_AUTHORITY_TOKEN');
  const tenantId=required(env,'IDENTITY_DII_STATE_AUTHORITY_TENANT_ID',128);
  const authority=createDiiIdentityStateAuthorityClient({
    endpoint,serviceToken,fetchImpl,
    ...(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS
      ? {timeoutMs:Number(env.IDENTITY_DII_STATE_AUTHORITY_TIMEOUT_MS)} : {}),
  });
  const organisationRegistry=new DiiStateAuthorityOrganisationRegistry({authority,tenantId});
  return Object.freeze({
    authority,
    organisationRegistry,
    healthCheck:()=>organisationRegistry.healthCheck(),
  });
}

export default createDiiStateAuthorityOrganisationRuntime;
