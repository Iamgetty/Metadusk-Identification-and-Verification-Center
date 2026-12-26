import { createPublicKey } from 'node:crypto';
import { createHttpPortableIdentityCredentialAuthority } from './http-portable-identity-credential-authority.mjs';
import { createHttpPortableAuditCheckpointWitness } from './http-portable-audit-checkpoint-witness.mjs';
import { createPortableAuditCheckpointWitness } from '../src/portable-audit-checkpoint-witness.mjs';
import { createPortableCredentialOidcStateStore } from '../src/portable-credential-oidc-state-store.mjs';
import { createPortableIdentityCredentialService } from '../src/portable-identity-credential-service.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';

/**
 * Composes the database-independent DII first-party runtime from an external
 * durable authority. Startup fails closed until the remote tenant readiness
 * probe confirms the versioned authority contract and its declared guarantees.
 */
export async function createPortableIdentityRuntime({
  env = process.env,
  tenantId,
  signingKeyStore,
  proofingVerifier,
  holderProofVerifier,
  fetchImpl = globalThis.fetch,
  clock,
} = {}) {
  if (typeof tenantId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) {
    throw new TypeError('A valid DII tenant identifier is required.');
  }
  let auditVerificationKeys;
  try {
    auditVerificationKeys = JSON.parse(env.IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON ?? 'null');
  } catch {
    throw new TypeError('IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON must contain valid JSON.');
  }
  if (!Array.isArray(auditVerificationKeys) || auditVerificationKeys.length === 0) {
    throw new TypeError('A DII-owned trusted audit-verification public-key set is required.');
  }
  const authority = createHttpPortableIdentityCredentialAuthority({ env, fetchImpl });
  const ready = await authority.healthCheck({ tenantId });
  if (ready !== true) {
    await authority.close?.();
    throw Object.assign(new Error('External portable identity authority is not ready or has not proven its required contract profile.'), {
      code: 'PORTABLE_AUTHORITY_NOT_READY',
    });
  }
  let credentialService;
  let oidcStateStore;
  let auditCheckpointWitness;
  let auditCheckpointWitnessTransport;
  try {
    auditCheckpointWitnessTransport = createHttpPortableAuditCheckpointWitness({ env, fetchImpl });
    auditCheckpointWitness = createPortableAuditCheckpointWitness({
      witness: auditCheckpointWitnessTransport,
      trustedKeys: auditVerificationKeys.map(({ keyId, publicJwk }) => ({
        keyId,
        publicKey: createPublicKey({ key: publicJwk, format: 'jwk' }),
      })),
      ...(clock ? { clock } : {}),
    });
    if (await auditCheckpointWitnessTransport.healthCheck({ tenantId }) !== true) {
      throw Object.assign(new Error('Independent durable audit checkpoint witness readiness check failed.'), {
        code: 'PORTABLE_AUDIT_WITNESS_NOT_READY',
      });
    }
    credentialService = createPortableIdentityCredentialService({
      signingKeyStore,
      authority,
      proofingVerifier,
      holderProofVerifier,
      auditVerificationKeys,
      auditCheckpointWitness,
      issuer: env.IDENTITY_PORTABLE_CREDENTIAL_ISSUER,
      audience: env.IDENTITY_PORTABLE_CREDENTIAL_AUDIENCE,
      expectedOrigins: [env.IDENTITY_PORTABLE_CREDENTIAL_ORIGIN],
      rpId: env.IDENTITY_PORTABLE_CREDENTIAL_RP_ID,
      ...(clock ? { clock } : {}),
    });
    oidcStateStore = createPortableCredentialOidcStateStore({ authority, tenantId });
    if (await oidcStateStore.healthCheck() !== true) {
      throw new Error('External authority OIDC state readiness check failed.');
    }
  } catch (error) {
    await authority.close?.();
    throw error;
  }
  let closed = false;
  const oidcProviders = new Set();
  return Object.freeze({
    authority,
    credentialService,
    oidcStateStore,
    auditCheckpointWitness,
    // Reuses the external authority-backed state adapter for delegated OIDC
    // authorization codes, PKCE state, encrypted sessions and revocation.
    createDelegatedOidcProvider: async () => {
      if (closed) throw new Error('Portable identity runtime is closed.');
      const provider = await createOidcAuthorizationCodeProvider({
        env,
        stateStore: oidcStateStore,
        fetchImpl,
      });
      oidcProviders.add(provider);
      return provider;
    },
    healthCheck: async () => {
      if (closed) return false;
      const authorityReady = await authority.healthCheck({ tenantId });
      if (closed || authorityReady !== true) return false;
      const oidcReady = await oidcStateStore.healthCheck();
      if (closed || oidcReady !== true) return false;
      const witnessReady = await auditCheckpointWitnessTransport.healthCheck({ tenantId });
      return !closed && witnessReady === true;
    },
    close: async () => {
      if (closed) return;
      closed = true;
      for (const provider of oidcProviders) {
        try { await provider.close?.(); } catch { /* continue closing other provider resources */ }
      }
      oidcProviders.clear();
      await authority.close?.();
    },
  });
}
