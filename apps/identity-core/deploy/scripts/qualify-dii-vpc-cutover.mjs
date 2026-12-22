import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

export const DII_VPC_CUTOVER = Object.freeze({
  accountId: '4cf953eee1192fb2be5e820b44e17f57',
  diiServiceId: '01a24093-3777-7cd0-9dc0-e818b99174e2',
  mtsServiceId: '01a24093-3b3f-7492-8339-6ad95914c235',
  diiTunnelId: '47b5d02d-9106-4357-b6d2-5978cc84a4bb',
  diiHost: '10.80.1.64',
  diiPort: 8789,
  gateway: 'https://metadusk-identity.metadusk.workers.dev',
});

const apiBase = 'https://api.cloudflare.com/client/v4';
const required = (value, name) => {
  if (typeof value !== 'string' || !value.trim()) throw new Error(name + ' is required.');
  return value;
};
const servicePath = id => '/accounts/' + DII_VPC_CUTOVER.accountId + '/connectivity/directory/services/' + id;

export function serviceFingerprint(service) {
  return JSON.stringify({
    service_id: service?.service_id,
    type: service?.type,
    name: service?.name,
    http_port: service?.http_port ?? null,
    https_port: service?.https_port ?? null,
    host: {
      ipv4: service?.host?.ipv4 ?? null,
      ipv6: service?.host?.ipv6 ?? null,
      hostname: service?.host?.hostname ?? null,
      network: { tunnel_id: service?.host?.network?.tunnel_id ?? null },
      resolver_network: service?.host?.resolver_network ?? null,
    },
  });
}

export function isExpectedDiiTarget(service) {
  return service?.service_id === DII_VPC_CUTOVER.diiServiceId &&
    service?.type === 'http' &&
    service?.name === 'metadusk-dii-identity-api' &&
    service?.http_port === DII_VPC_CUTOVER.diiPort &&
    service?.host?.ipv4 === DII_VPC_CUTOVER.diiHost &&
    service?.host?.network?.tunnel_id === DII_VPC_CUTOVER.diiTunnelId;
}

export function isExpectedMtsService(service) {
  return service?.service_id === DII_VPC_CUTOVER.mtsServiceId &&
    service?.type === 'http' &&
    service?.name === 'metadusk-mts-verification-api' &&
    service?.http_port === 8080 &&
    service?.host?.ipv4 === '172.21.0.5' &&
    service?.host?.network?.tunnel_id === 'af419555-24b2-4349-ae43-696d2e8d7684';
}

async function cloudflareRequest(path, { method = 'GET', body, token, fetchImpl }) {
  const response = await fetchImpl(apiBase + path, {
    method,
    headers: {
      authorization: 'Bearer ' + token,
      accept: 'application/json',
      'content-type': 'application/json',
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  let payload;
  try { payload = await response.json(); } catch { throw new Error('Cloudflare API returned an invalid response.'); }
  if (!response.ok || payload?.success !== true) throw new Error('Cloudflare API request failed.');
  return payload.result;
}

async function readJson(url, fetchImpl) {
  const response = await fetchImpl(url, {
    method: 'GET',
    headers: { accept: 'application/json', 'cache-control': 'no-store' },
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('DII gateway smoke check failed.');
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) throw new Error('DII gateway smoke check returned an invalid content type.');
  return response.json();
}

async function smokeDiiGateway(fetchImpl) {
  const health = await fetchImpl(DII_VPC_CUTOVER.gateway + '/health/ready', {
    method: 'GET', headers: { accept: 'application/json', 'cache-control': 'no-store' },
    redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  if (!health.ok) throw new Error('Shared gateway DII readiness check failed.');
  const discovery = await readJson(DII_VPC_CUTOVER.gateway + '/.well-known/openid-configuration', fetchImpl);
  const expectedIssuer = DII_VPC_CUTOVER.gateway;
  if (discovery.issuer !== expectedIssuer) throw new Error('Shared gateway DII issuer discovery does not match the established hostname.');
  const jwksUrl = new URL(discovery.jwks_uri ?? '');
  if (jwksUrl.origin !== expectedIssuer || jwksUrl.pathname !== '/oauth2/jwks' ||
      jwksUrl.search || jwksUrl.hash) throw new Error('Shared gateway DII discovery advertises an unexpected JWKS endpoint.');
  const jwks = await readJson(jwksUrl.href, fetchImpl);
  const privateFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
  if (!Array.isArray(jwks.keys) || jwks.keys.length < 1 || jwks.keys.length > 12 ||
      jwks.keys.some(key => privateFields.some(field => Object.hasOwn(key, field)))) {
    throw new Error('Shared gateway DII JWKS is empty, oversized or contains private key material.');
  }
}

export async function qualifyAndCutoverDiiVpc({
  env = process.env,
  fetchImpl = globalThis.fetch,
  mode = '--check',
} = {}) {
  if (!['--check', '--apply'].includes(mode)) throw new Error('Use --check or --apply.');
  const token = required(env.CLOUDFLARE_API_TOKEN, 'CLOUDFLARE_API_TOKEN');
  const originHealthUrl = env.DII_ORIGIN_HEALTH_URL ?? 'http://' + DII_VPC_CUTOVER.diiHost + ':' + DII_VPC_CUTOVER.diiPort + '/health/ready';
  const originUrl = new URL(originHealthUrl);
  if (originUrl.protocol !== 'http:' || originUrl.hostname !== DII_VPC_CUTOVER.diiHost ||
      originUrl.port !== String(DII_VPC_CUTOVER.diiPort) || originUrl.pathname !== '/health/ready' ||
      originUrl.username || originUrl.password || originUrl.search || originUrl.hash) {
    throw new Error('DII_ORIGIN_HEALTH_URL must target the dedicated private DII origin readiness endpoint.');
  }

  const diiPath = servicePath(DII_VPC_CUTOVER.diiServiceId);
  const mtsPath = servicePath(DII_VPC_CUTOVER.mtsServiceId);
  const beforeDii = await cloudflareRequest(diiPath, { token, fetchImpl });
  const beforeMts = await cloudflareRequest(mtsPath, { token, fetchImpl });
  if (!isExpectedMtsService(beforeMts)) throw new Error('MTS VPC service does not match its approved baseline; refusing DII cutover.');
  const beforeMtsFingerprint = serviceFingerprint(beforeMts);

  const tunnel = await cloudflareRequest(
    '/accounts/' + DII_VPC_CUTOVER.accountId + '/cfd_tunnel/' + DII_VPC_CUTOVER.diiTunnelId,
    { token, fetchImpl },
  );
  const originHealth = await fetchImpl(originHealthUrl, {
    method: 'GET', headers: { accept: 'application/json', 'cache-control': 'no-store' },
    redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  if (!originHealth.ok) throw new Error('Dedicated DII origin is not ready; VPC service was not changed.');
  if (tunnel?.status !== 'healthy') throw new Error('Dedicated DII Cloudflare tunnel is not healthy; VPC service was not changed.');

  const target = {
    type: 'http',
    name: 'metadusk-dii-identity-api',
    host: {
      ipv4: DII_VPC_CUTOVER.diiHost,
      network: { tunnel_id: DII_VPC_CUTOVER.diiTunnelId },
    },
    http_port: DII_VPC_CUTOVER.diiPort,
  };

  if (mode === '--check') {
    return Object.freeze({
      mode,
      ready: true,
      alreadyCutOver: isExpectedDiiTarget(beforeDii),
      currentDii: {
        serviceId: beforeDii.service_id,
        name: beforeDii.name,
        host: beforeDii.host?.ipv4,
        tunnelId: beforeDii.host?.network?.tunnel_id,
        port: beforeDii.http_port,
      },
      target,
      tunnelStatus: tunnel.status,
      originReady: true,
      mtsUnchanged: serviceFingerprint(beforeMts) === beforeMtsFingerprint,
      mutationPerformed: false,
    });
  }

  if (env.DII_VPC_SERVICE_CUTOVER_APPROVED !== 'true') {
    throw new Error('Apply requires DII_VPC_SERVICE_CUTOVER_APPROVED=true.');
  }
  if (isExpectedDiiTarget(beforeDii)) {
    await smokeDiiGateway(fetchImpl);
    return Object.freeze({ mode, ready: true, alreadyCutOver: true, mtsUnchanged: true, mutationPerformed: false });
  }

  const previousConfig = {
    type: beforeDii.type,
    name: beforeDii.name,
    host: beforeDii.host,
    ...(beforeDii.http_port !== null && beforeDii.http_port !== undefined ? { http_port: beforeDii.http_port } : {}),
    ...(beforeDii.https_port !== null && beforeDii.https_port !== undefined ? { https_port: beforeDii.https_port } : {}),
  };
  let updated = false;
  try {
    updated = true;
    await cloudflareRequest(diiPath, { method: 'PUT', body: target, token, fetchImpl });
    const afterDii = await cloudflareRequest(diiPath, { token, fetchImpl });
    if (!isExpectedDiiTarget(afterDii)) throw new Error('DII VPC service target did not match the approved dedicated origin.');
    const afterMts = await cloudflareRequest(mtsPath, { token, fetchImpl });
    if (serviceFingerprint(afterMts) !== beforeMtsFingerprint) throw new Error('MTS VPC service configuration changed unexpectedly.');
    await smokeDiiGateway(fetchImpl);
    return Object.freeze({ mode, ready: true, alreadyCutOver: false, mtsUnchanged: true, mutationPerformed: true });
  } catch {
    if (updated) {
      try { await cloudflareRequest(diiPath, { method: 'PUT', body: previousConfig, token, fetchImpl }); } catch {}
    }
    throw new Error('DII VPC cutover failed. The previous DII VPC service configuration was restored where possible; MTS was not targeted.');
  }
}

async function main() {
  const mode = process.argv[2] ?? '--check';
  const report = await qualifyAndCutoverDiiVpc({ mode });
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(() => {
    process.stderr.write('DII VPC qualification/cutover failed. No MTS configuration was targeted.\n');
    process.exitCode = 1;
  });
}
