import { createServer } from 'node:http';
import { createRemoteCustomerMetadataStore } from '../src/remote-customer-metadata-store.mjs';
import { createCustomerMetadataRegistries } from '../src/customer-metadata-store.mjs';
import { createOidcAuthorizationCodeProvider } from '../src/oidc-authorization-code-provider.mjs';

const TENANT_PATTERN = /^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/;
const SUBJECT_PATTERN = /^(?:synthetic|conformance)-[A-Za-z0-9._:-]{1,100}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]']);

function required(name) {
  const value = process.env[name];
  if (typeof value !== 'string' || !value.trim()) throw new Error(name + ' is required.');
  return value;
}

function callbackConfiguration(env) {
  const redirect = new URL(required('IDENTITY_OIDC_REDIRECT_URI'));
  if (redirect.protocol !== 'http:' || !LOOPBACK_HOSTS.has(redirect.hostname) ||
      redirect.username || redirect.password || redirect.search || redirect.hash) {
    throw new Error('OIDC conformance requires a loopback HTTP redirect URI registered only for this isolated test.');
  }
  if (env.IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT !== 'true') {
    throw new Error('Set IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT=true only for this staging/test conformance run.');
  }
  const port = Number(redirect.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('The OIDC loopback callback must use an explicit unprivileged port.');
  const host = redirect.hostname.replace(/^\[|\]$/g, '');
  return { redirect, host, port, path: redirect.pathname };
}

function waitForCallback(server, callbackPath, timeoutMs = 300000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      server.close();
      reject(new Error('OIDC callback timed out.'));
    }, timeoutMs);
    server.on('request', (request, response) => {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1');
      if (request.method !== 'GET' || url.pathname !== callbackPath) {
        response.writeHead(404, { 'cache-control': 'no-store' }).end('Not found.');
        return;
      }
      clearTimeout(timer);
      const error = url.searchParams.get('error');
      const code = url.searchParams.get('code');
      const state = url.searchParams.get('state');
      response.writeHead(error || !code || !state ? 400 : 200, {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
      }).end(error || !code || !state
        ? 'Identity provider authorization was not completed. You may close this window.'
        : 'Identity provider authorization received. You may close this window and return to the terminal.');
      if (error || !code || !state) reject(new Error('OIDC provider returned an incomplete or rejected authorization callback.'));
      else resolve({ code, state });
    });
  });
}

async function listen(server, host, port) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
}

async function closeServer(server) {
  if (!server?.listening) return;
  await new Promise(resolve => server.close(() => resolve()));
}

async function main() {
  const env = process.env;
  if (!['staging', 'test'].includes(env.NODE_ENV)) {
    throw new Error('OIDC provider conformance is restricted to explicit staging or test mode.');
  }
  if (env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Explicit authorization for synthetic customer metadata writes is required.');
  }

  const tenantId = required('IDENTITY_CUSTOMER_TENANT_ID');
  const expectedSubject = required('IDENTITY_CONFORMANCE_EXPECTED_OIDC_SUBJECT');
  if (!TENANT_PATTERN.test(tenantId) || !SUBJECT_PATTERN.test(expectedSubject)) {
    throw new Error('Conformance requires a reserved synthetic tenant and synthetic OIDC subject.');
  }

  const callback = callbackConfiguration(env);
  const server = createServer();
  let metadata;
  let provider;
  let sessionToken;
  let passed = false;

  try {
    await listen(server, callback.host, callback.port);
    const remoteProvider = createRemoteCustomerMetadataStore({ tenantId, env });
    metadata = createCustomerMetadataRegistries({ provider: remoteProvider, tenantId });
    provider = await createOidcAuthorizationCodeProvider({ env, stateStore: metadata.oidcLoginStateStore });

    const metadataHealthy = await metadata.healthCheck();
    const identityHealthy = await provider.healthCheck();
    if (!metadataHealthy || !identityHealthy) {
      throw new Error('The customer metadata or OIDC provider health check failed.');
    }

    const login = await provider.beginLogin();
    if (typeof login?.authorizationUrl !== 'string' || !login.authorizationUrl.startsWith('https://')) {
      throw new Error('The OIDC provider did not produce a valid HTTPS authorization URL.');
    }
    process.stdout.write('Open this URL and authenticate using the dedicated synthetic conformance account:\n');
    process.stdout.write(login.authorizationUrl + '\n');
    process.stdout.write('Waiting for the registered loopback callback (maximum five minutes)...\n');

    const callbackPromise = waitForCallback(server, callback.path);
    const callbackResult = await callbackPromise;
    const result = await provider.completeLogin(callbackResult);
    sessionToken = result?.sessionToken;
    if (typeof sessionToken !== 'string' || result.identity?.subject !== expectedSubject ||
        result.identity?.status !== 'active') {
      throw new Error('The OIDC provider returned an unexpected synthetic identity.');
    }

    const verified = await provider.verifySession(sessionToken);
    if (!verified || verified.subject !== expectedSubject || Date.parse(verified.expiresAt) <= Date.now()) {
      throw new Error('The OIDC provider did not verify the issued synthetic session.');
    }

    const replayRejected = await provider.completeLogin(callbackResult).then(() => false, () => true);
    if (!replayRejected) throw new Error('The OIDC provider accepted a replayed authorization state.');

    const identity = await provider.getIdentity(expectedSubject);
    if (!identity || identity.subject !== expectedSubject || identity.status !== 'active') {
      throw new Error('The OIDC provider did not persist the expected synthetic identity snapshot.');
    }

    const revoked = await provider.revokeSession(sessionToken);
    if (revoked !== true || await provider.verifySession(sessionToken) !== null) {
      throw new Error('The OIDC provider did not enforce synthetic session revocation.');
    }
    sessionToken = null;
    passed = true;
    process.stdout.write(JSON.stringify({
      passed: true,
      checks: [
        'customer-metadata-health',
        'oidc-discovery-and-jwks-health',
        'authorization-code-pkce-login',
        'single-use-authorization-state-replay-rejection',
        'issuer-audience-signature-and-nonce-validation',
        'synthetic-identity-persistence',
        'session-verification',
        'session-revocation-and-enforcement',
      ],
    }, null, 2) + '\n');
  } finally {
    if (sessionToken && provider) {
      try { await provider.revokeSession(sessionToken); } catch {}
    }
    await closeServer(server);
    if (typeof provider?.close === 'function') {
      try { await provider.close(); } catch { passed = false; }
    }
    if (typeof metadata?.close === 'function') {
      try { await metadata.close(); } catch { passed = false; }
    }
  }

  if (!passed) process.exitCode = 1;
}

main().catch(() => {
  process.stderr.write('OIDC provider conformance failed. Verify the isolated synthetic configuration and inspect redacted provider logs.\n');
  process.exitCode = 1;
});
