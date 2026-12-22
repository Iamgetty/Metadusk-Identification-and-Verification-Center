import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { createPostgresCustomerMetadataStore } from '../src/postgres-customer-metadata-store.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';
const b64 = value => Buffer.from(value).toString('base64url');
const json = value => new Response(JSON.stringify(value), { status: 200, headers: { 'content-type': 'application/json' } });
const requireEnv = name => { const value = process.env[name]; if (typeof value !== 'string' || !value.trim()) throw new Error(name + ' is required.'); return value.trim(); };
async function main() {
  const runId = randomUUID(), env = process.env;
  if (!['staging', 'test'].includes(env.NODE_ENV) || env.IDENTITY_OIDC_CONFORMANCE_APPROVED !== 'true') throw new Error('Synthetic PostgreSQL OIDC conformance requires explicit staging/test approval.');
  const tenantId = requireEnv('IDENTITY_CUSTOMER_TENANT_ID');
  if (!/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId)) throw new Error('A reserved synthetic conformance tenant is required.');
  const issuer = requireEnv('IDENTITY_OIDC_ISSUER'), clientId = requireEnv('IDENTITY_OIDC_CLIENT_ID');
  const clientSecret = requireEnv('IDENTITY_OIDC_CLIENT_SECRET');
  const redirectUri = requireEnv('IDENTITY_OIDC_REDIRECT_URI'), expectedSubject = requireEnv('IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT');
  if (!/^https:\/\//.test(issuer) || !/^https:\/\//.test(redirectUri)) throw new Error('Synthetic OIDC issuer and redirect must use HTTPS URLs.');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'dii-synthetic-' + runId, use: 'sig', alg: 'RS256' };
  const metadata = await createPostgresCustomerMetadataStore({ tenantId, env });
  let provider, sessionToken = null, identityCreated = false, authorization = null;
  const fetchImpl = async (input, options = {}) => {
    const url = String(input), discovery = new URL('.well-known/openid-configuration', issuer.endsWith('/') ? issuer : issuer + '/').href;
    if (url === discovery) return json({ issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks', userinfo_endpoint: issuer + '/userinfo', response_types_supported: ['code'], code_challenge_methods_supported: ['S256'] });
    if (url === issuer + '/jwks') return json({ keys: [jwk] });
    if (url === issuer + '/token') {
      const form = new URLSearchParams(options.body);
      const encodeFormValue = value => new URLSearchParams({ value }).toString().slice('value='.length);
      const expectedBasic = 'Basic ' + Buffer.from(encodeFormValue(clientId) + ':' + encodeFormValue(clientSecret)).toString('base64');
      if (!authorization || options.headers?.authorization !== expectedBasic || form.get('grant_type') !== 'authorization_code' || form.get('code') !== 'synthetic-authorization-code' || form.get('redirect_uri') !== redirectUri || b64(createHash('sha256').update(form.get('code_verifier') ?? '').digest()) !== authorization.codeChallenge) return new Response(null, { status: 400 });
      const now = Math.floor(Date.now() / 1000), header = b64(JSON.stringify({ alg: 'RS256', kid: jwk.kid, typ: 'JWT' }));
      const claims = b64(JSON.stringify({ iss: issuer, aud: clientId, sub: expectedSubject, exp: now + 600, iat: now, nonce: authorization.nonce }));
      const inputJwt = header + '.' + claims, signature = sign('RSA-SHA256', Buffer.from(inputJwt), privateKey).toString('base64url');
      return json({ token_type: 'Bearer', access_token: 'synthetic-access-token', expires_in: 600, id_token: inputJwt + '.' + signature });
    }
    if (url === issuer + '/userinfo') { if (options.headers?.authorization !== 'Bearer synthetic-access-token') return new Response(null, { status: 401 }); return json({ sub: expectedSubject, name: 'DII Synthetic Conformance User' }); }
    throw new Error('Unexpected synthetic OIDC endpoint request.');
  };
  const createProvider = () => createOidcAuthorizationCodeProvider({ env, fetchImpl, stateStore: {
    saveOidcLoginState: (...args) => metadata.oauthState.saveOidcLoginState(...args),
    consumeOidcLoginState: (...args) => metadata.oauthState.consumeOidcLoginState(...args),
    saveOidcSession: (...args) => metadata.oauthState.saveOidcSession(...args),
    getOidcSession: (...args) => metadata.oauthState.getOidcSession(...args),
    deleteOidcSession: (...args) => metadata.oauthState.deleteOidcSession(...args),
    saveOidcIdentity: async (...args) => { await metadata.oauthState.saveOidcIdentity(...args); identityCreated = true; },
    getOidcIdentity: (...args) => metadata.oauthState.getOidcIdentity(...args),
  } });
  try {
    provider = await createProvider();
    const login = await provider.beginLogin(), authUrl = new URL(login.authorizationUrl);
    authorization = { nonce: authUrl.searchParams.get('nonce'), codeChallenge: authUrl.searchParams.get('code_challenge') };
    const state = authUrl.searchParams.get('state');
    if (!authorization.nonce || !authorization.codeChallenge || authUrl.searchParams.get('code_challenge_method') !== 'S256' || state?.length !== 43) throw new Error('OIDC authorization request omitted PKCE, nonce or state.');
    const session = await provider.completeLogin({ code: 'synthetic-authorization-code', state });
    sessionToken = session.sessionToken;
    if (session.identity?.subject !== expectedSubject) throw new Error('OIDC identity subject mismatch.');
    let replayRejected = false; try { await provider.completeLogin({ code: 'synthetic-authorization-code', state }); } catch { replayRejected = true; }
    if (!replayRejected) throw new Error('OIDC authorization state replay was accepted.');
    await provider.close(); provider = await createProvider();
    const verified = await provider.verifySession(sessionToken);
    if (!verified || verified.subject !== expectedSubject || verified.identity?.subject !== expectedSubject) throw new Error('OIDC session did not survive provider recreation using PostgreSQL state.');
    if (await provider.revokeSession(sessionToken) !== true || await provider.verifySession(sessionToken) !== null) throw new Error('OIDC local session revocation did not persist.');
    sessionToken = null; await metadata.oauthState.deleteOidcIdentity(expectedSubject); identityCreated = false;
    process.stdout.write(JSON.stringify({ runId, runnerContractVersion: '1.0.0', passed: true, checks: ['authorization-code','pkce-s256','state-single-use','nonce','id-token-signature','userinfo-subject','durable-session','session-revocation'].map(id => ({ id, passed: true })) }, null, 2) + '\n');
  } finally {
    if (sessionToken && provider) await provider.revokeSession(sessionToken).catch(() => {});
    if (identityCreated) await metadata.oauthState.deleteOidcIdentity(expectedSubject).catch(() => {});
    if (provider) await provider.close(); await metadata.close();
  }
}
main().catch(() => { process.stderr.write(JSON.stringify({ status: 'failed', error: 'Synthetic PostgreSQL OIDC conformance failed; inspect redacted staging logs.' }) + '\n'); process.exitCode = 1; });
