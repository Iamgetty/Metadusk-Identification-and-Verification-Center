import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';

const FORBIDDEN_FIELDS = new Set([
  'password', 'passwordHash', 'password_hash', 'secret', 'secretHash', 'secret_hash',
  'clientSecret', 'client_secret', 'clientSecretHash', 'client_secret_hash',
  'serviceSecret', 'service_secret', 'mfaSecret', 'mfa_secret',
  'recoverySecret', 'recovery_secret', 'privateKey', 'private_key',
  'accessToken', 'access_token', 'refreshToken', 'refresh_token',
]);

const SECRET_PROVIDER_ERROR = Object.freeze({
  code: 'MIS_SECRET_PROVIDER_REQUIRED',
  message: 'MIS does not store application or service-identity credential verifiers; configure the separately approved secret provider.',
});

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
 * The shared DII remote metadata transport uses /v1/metadata. The MIS v1
 * provider contract has a dedicated /v1/dii/metadata namespace. Keep the
 * existing customer-provider contract unchanged and translate only this
 * MIS adapter's requests. The legacy maintenance cleanup call maps to the
 * MIS system cleanup operation.
 */
function mapMisRoute(url) {
  const target = new URL(url.toString());
  const match = target.pathname.match(/^\/v1\/metadata\/([A-Za-z][A-Za-z0-9]*)\/([A-Za-z][A-Za-z0-9]*)$/);
  if (!match) return target;
  const group = match[1] === 'maintenance' ? 'system' : match[1];
  target.pathname = '/v1/dii/metadata/' + group + '/' + match[2];
  return target;
}

function unavailableSecretProvider() {
  return Promise.reject(Object.assign(new Error(SECRET_PROVIDER_ERROR.message), {
    code: SECRET_PROVIDER_ERROR.code,
  }));
}

/**
 * DII's stable MIS plug-in socket.
 *
 * MIS owns approved metadata persistence and tenant isolation. Credential
 * verifier operations remain outside MIS and fail closed until a separate
 * approved provider is composed. No local cache, queue or fallback exists.
 */
export function createCustomerMetadataStore({ tenantId, env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const endpoint = env.IDENTITY_MIS_API_URL;
  const token = env.IDENTITY_MIS_API_TOKEN;
  if (typeof endpoint !== 'string' || !endpoint.trim()) {
    throw new TypeError('IDENTITY_MIS_API_URL is required for the MIS metadata socket.');
  }
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096 || /[\r\n]/.test(token)) {
    throw new TypeError('IDENTITY_MIS_API_TOKEN must be injected by the deployment secret manager.');
  }
  const guardedFetch = async (url, options = {}) => {
    if (typeof options.body === 'string') {
      let payload;
      try { payload = JSON.parse(options.body); }
      catch { throw new Error('MIS metadata socket requires valid JSON requests.'); }
      assertMetadataOnly(payload);
    }
    return fetchImpl(mapMisRoute(url), options);
  };
  const remote = createRemoteCustomerMetadataStore({
    tenantId,
    fetchImpl: guardedFetch,
    env: {
      ...env,
      IDENTITY_CUSTOMER_METADATA_API_URL: endpoint,
      IDENTITY_CUSTOMER_METADATA_API_TOKEN: token,
    },
  });

  // These four methods are deliberately not sent to MIS. Its v1 contract
  // returns 501 for verifier operations because credential secrets belong
  // to a separately approved authentication/secret provider.
  const applications = Object.freeze({
    ...remote.applications,
    authenticate: unavailableSecretProvider,
    rotate: unavailableSecretProvider,
  });
  const serviceIdentities = Object.freeze({
    ...remote.serviceIdentities,
    authenticate: unavailableSecretProvider,
    rotate: unavailableSecretProvider,
  });

  return Object.freeze({
    ...remote,
    applications,
    serviceIdentities,
  });
}

export default createCustomerMetadataStore;
