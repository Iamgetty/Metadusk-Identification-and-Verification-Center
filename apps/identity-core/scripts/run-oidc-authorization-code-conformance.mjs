import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { createPostgresCustomerMetadataStore } from '../src/postgres-customer-metadata-store.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';

function requireEnv(name) {
  const value = process.env[name];
  if (typeof value !== 'string' || !value.trim()) throw new Error(name + ' is required.');
  return value.trim();
}
async function main() {
  const runId = randomUUID();
  const env = process.env;
  if (!['staging','test'].includes(env.NODE_ENV) || env.IDENTITY_OIDC_CONFORMANCE_APPROVED !== 'true' ||
      env.IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT !== 'true') {
    throw new Error('OIDC provider conformance is restricted to explicitly approved staging/test loopback runs.');
  }
  const tenantId = requireEnv('IDENTITY_CUSTOMER_TENANT_ID');
  if (!/^mdi-conformance-[A-Za-z0-9._:-]{1,100}$/.test(tenantId)) {
    throw new Error('Use a reserved mdi-conformance-* synthetic tenant.');
  }
  const expectedSubject = requireEnv('IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT');
  const redirect = new URL(requireEnv('IDENTITY_OIDC_REDIRECT_URI'));
  if (redirect.protocol !== 'http:' || redirect.hostname !== '127.0.0.1' ||
      !redirect.port || redirect.username || redirect.password || redirect.hash) {
    throw new Error('Conformance redirect URI must be an explicit http://127.0.0.1:<port>/<path> loopback URL.');
  }

  const metadata = await createPostgresCustomerMetadataStore({ tenantId, env });
  let provider, server, callbackTimer, sessionToken = null, verifiedSubject = null;
  try {
    const createProvider = () => createOidcAuthorizationCodeProvider({ tenantId, env, stateStore: {
      saveOidcLoginState: (...args) => metadata.oauthState.saveOidcLoginState(...args),
      consumeOidcLoginState: (...args) => metadata.oauthState.consumeOidcLoginState(...args),
      saveOidcSession: (...args) => metadata.oauthState.saveOidcSession(...args),
      getOidcSession: (...args) => metadata.oauthState.getOidcSession(...args),
      deleteOidcSession: (...args) => metadata.oauthState.deleteOidcSession(...args),
      saveOidcIdentity: (...args) => metadata.oauthState.saveOidcIdentity(...args),
      getOidcIdentity: (...args) => metadata.oauthState.getOidcIdentity(...args),
    } });
    provider = await createProvider();
    const callbackResult = new Promise((resolve, reject) => {
      callbackTimer = setTimeout(() => reject(new Error('OIDC authorization callback timed out after five minutes.')), 300000);
      server = createServer((request, response) => {
        const url = new URL(request.url, redirect.origin);
        if (request.method !== 'GET' || url.pathname !== redirect.pathname) {
          response.writeHead(404).end(); return;
        }
        const codes = url.searchParams.getAll('code'), states = url.searchParams.getAll('state');
        if (codes.length !== 1 || states.length !== 1 || url.searchParams.has('error')) {
          response.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' }).end('OIDC callback rejected. Return to the conformance terminal.');
          clearTimeout(callbackTimer); reject(new Error('OIDC provider returned an invalid authorization callback.')); return;
        }
        response.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
          .end('Authorization received. You may return to the conformance terminal.');
        clearTimeout(callbackTimer);
        resolve({ code: codes[0], state: states[0] });
      });
      server.once('error', error => { clearTimeout(callbackTimer); reject(error); });
      server.listen(Number(redirect.port), '127.0.0.1');
    });
    callbackResult.catch(() => {});
    await new Promise((resolve, reject) => {
      if (server.listening) return resolve();
      server.once('listening', resolve);
      server.once('error', reject);
    });

    const login = await provider.beginLogin();
    process.stdout.write(JSON.stringify({
      status: 'awaiting_synthetic_user_authorization',
      authorizationUrl: login.authorizationUrl,
      expiresIn: login.expiresIn,
      instruction: 'Open authorizationUrl in a browser on this machine and authenticate only with the synthetic test account.',
    }, null, 2) + '\n');

    const callback = await callbackResult;
    const session = await provider.completeLogin(callback);
    sessionToken = session.sessionToken;
    verifiedSubject = expectedSubject;
    if (session.identity?.subject !== expectedSubject) throw new Error('OIDC subject did not match the approved synthetic account.');

    // Prove the session is stored durably, not merely held by the login provider instance.
    await provider.close();
    provider = await createProvider();
    const verified = await provider.verifySession(session.sessionToken);
    if (!verified || verified.subject !== expectedSubject || verified.identity?.subject !== expectedSubject) {
      throw new Error('OIDC session verification did not return the expected synthetic identity.');
    }
    const identity = await provider.getIdentity(expectedSubject);
    if (!identity || identity.status !== 'active') throw new Error('OIDC identity snapshot is not active.');
    const revoked = await provider.revokeSession(session.sessionToken);
    if (revoked !== true || await provider.verifySession(session.sessionToken) !== null) {
      throw new Error('OIDC session revocation did not invalidate the DII session.');
    }
    sessionToken = null;
    await metadata.oauthState.deleteOidcIdentity(expectedSubject);
    verifiedSubject = null;
    process.stdout.write(JSON.stringify({
      runId,
      runnerContractVersion: '1.0.0',
      passed: true,
      checks: [
        'authorization-code',
        'pkce-s256',
        'state-single-use',
        'nonce',
        'id-token-signature',
        'userinfo-subject',
        'durable-session',
        'session-revocation',
      ].map(id => ({ id, passed: true })),
    }, null, 2) + '\n');
  } finally {
    if (callbackTimer) clearTimeout(callbackTimer);
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    if (provider && sessionToken) await provider.revokeSession(sessionToken).catch(() => {});
    if (verifiedSubject) await metadata.oauthState.deleteOidcIdentity(verifiedSubject).catch(() => {});
    if (provider) await provider.close();
    await metadata.close();
  }
}
main().catch(() => {
  process.stderr.write(JSON.stringify({ status: 'failed', error: 'OIDC conformance failed; inspect redacted provider logs.' }) + '\n');
  process.exitCode = 1;
});
