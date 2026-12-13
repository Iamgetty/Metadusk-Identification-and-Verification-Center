import https from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const MAX_DISCOVERY_BYTES = 64 * 1024;
const REQUIRED_OIDC_ENDPOINTS = Object.freeze([
  'authorization_endpoint',
  'token_endpoint',
  'jwks_uri',
]);
const OPTIONAL_OIDC_ENDPOINTS = Object.freeze([
  'userinfo_endpoint',
  'revocation_endpoint',
  'introspection_endpoint',
]);

function fail(message) {
  throw new Error(message);
}

function parseHttpsUrl(value, name, { originOnly = false } = {}) {
  let url;
  try { url = new URL(value ?? ''); }
  catch { fail(name + ' must be a valid HTTPS URL.'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password ||
      url.hash || (originOnly && (url.pathname !== '/' || url.search))) {
    fail(name + ' must be an HTTPS URL without credentials or fragments' +
      (originOnly ? ', and must be an origin without path or query.' : '.'));
  }
  return url;
}

function publicIpv6(address) {
  if (isIP(address) !== 6) return false;
  const value = address.toLowerCase();
  if (value === '::' || value === '::1' || value.startsWith('::ffff:')) return false;
  const first = Number.parseInt(value.split(':')[0] || '0', 16);
  if ((first & 0xe000) !== 0x2000) return false; // Global-unicast 2000::/3 only.
  if (value.startsWith('2001:db8:')) return false; // Documentation prefix.
  return true;
}

async function resolvePublicIpv6(hostname, resolver = dnsLookup) {
  let records;
  try { records = await resolver(hostname, { all: true, verbatim: true, family: 6 }); }
  catch { fail('An IPv6 DNS lookup failed for a required provider endpoint.'); }
  const addresses = [...new Set((records ?? []).map(record => record.address).filter(publicIpv6))].sort();
  if (!addresses.length) fail('A required provider endpoint has no usable public IPv6 address; IPv4 fallback is disabled.');
  return addresses;
}

function readResponseBounded(response) {
  return new Promise((resolveBody, rejectBody) => {
    const status = response.statusCode ?? 0;
    if (status >= 300 && status < 400) {
      response.resume();
      rejectBody(new Error('OIDC discovery redirects are not accepted.'));
      return;
    }
    if (status !== 200) {
      response.resume();
      rejectBody(new Error('OIDC discovery request failed.'));
      return;
    }
    const contentType = String(response.headers['content-type'] ?? '');
    const declared = response.headers['content-length'];
    if (!/^application\/json(?:\s*;|$)/i.test(contentType) ||
        (declared !== undefined && (!/^\d+$/.test(String(declared)) || Number(declared) > MAX_DISCOVERY_BYTES))) {
      response.resume();
      rejectBody(new Error('OIDC discovery response has an invalid content type or size.'));
      return;
    }
    const chunks = [];
    let total = 0;
    response.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_DISCOVERY_BYTES) {
        response.destroy(new Error('OIDC discovery response exceeded its size limit.'));
        return;
      }
      chunks.push(chunk);
    });
    response.on('end', () => {
      try {
        const value = JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
        resolveBody(value);
      } catch { rejectBody(new Error('OIDC discovery response is invalid JSON.')); }
    });
    response.on('error', () => rejectBody(new Error('OIDC discovery response could not be read.')));
  });
}

function fetchDiscoveryOverIpv6(url, pinnedAddress) {
  return new Promise((resolveDiscovery, rejectDiscovery) => {
    const request = https.request(url, {
      method: 'GET',
      headers: { accept: 'application/json', 'cache-control': 'no-store' },
      timeout: 5000,
      lookup: (_hostname, _options, callback) => callback(null, pinnedAddress, 6),
    }, response => {
      readResponseBounded(response).then(resolveDiscovery, rejectDiscovery);
    });
    request.on('timeout', () => request.destroy(new Error('OIDC discovery timed out.')));
    request.on('error', () => rejectDiscovery(new Error('OIDC discovery could not be reached over IPv6.')));
    request.end();
  });
}

function addRules(target, purpose, hostname, port, addresses) {
  for (const address of addresses) {
    const key = address + ':' + port;
    const existing = target.get(key);
    if (existing) existing.purposes.push(purpose);
    else target.set(key, { address: address + '/128', protocol: 'tcp', port, purposes: [purpose], hostname });
  }
}

export async function qualifyDiiProviderEgress({
  env = process.env,
  resolver = dnsLookup,
  discoveryFetcher = fetchDiscoveryOverIpv6,
} = {}) {
  if (!['staging', 'test'].includes(env.NODE_ENV)) {
    fail('Provider egress qualification is restricted to explicit staging or test mode.');
  }

  const rules = new Map();
  const endpoints = [];

  const expectedIssuer = env.IDENTITY_OIDC_ISSUER;
  const issuer = parseHttpsUrl(expectedIssuer, 'IDENTITY_OIDC_ISSUER');
  if (issuer.search) fail('IDENTITY_OIDC_ISSUER must not contain a query string.');
  const issuerAddresses = await resolvePublicIpv6(issuer.hostname, resolver);
  const issuerPath = issuer.pathname.endsWith('/') ? issuer.pathname.slice(0, -1) : issuer.pathname;
  const discoveryUrl = new URL(issuerPath + '/.well-known/openid-configuration', issuer.origin);
  let discovery;
  try { discovery = await discoveryFetcher(discoveryUrl, issuerAddresses[0]); }
  catch { fail('OIDC discovery failed over IPv6. No provider egress rules were produced.'); }
  if (discovery?.issuer !== expectedIssuer) {
    fail('OIDC discovery issuer does not exactly match the configured issuer.');
  }

  const discovered = [];
  for (const name of REQUIRED_OIDC_ENDPOINTS) {
    if (typeof discovery[name] !== 'string') fail('OIDC discovery is missing a required endpoint: ' + name);
    discovered.push([name, discovery[name]]);
  }
  for (const name of OPTIONAL_OIDC_ENDPOINTS) {
    if (discovery[name] !== undefined) discovered.push([name, discovery[name]]);
  }

  for (const [name, raw] of discovered) {
    const url = parseHttpsUrl(raw, 'OIDC ' + name);
    const addresses = await resolvePublicIpv6(url.hostname, resolver);
    endpoints.push({ name: 'oidc_' + name, hostname: url.hostname, port: Number(url.port || 443), ipv6: addresses });
    addRules(rules, 'oidc_' + name, url.hostname, Number(url.port || 443), addresses);
  }

  for (const [name, raw] of [
    ['customer_metadata_api', env.IDENTITY_CUSTOMER_METADATA_API_URL],
    ['remote_signer', env.IDENTITY_SIGNER_URL],
  ]) {
    const url = parseHttpsUrl(raw, name, { originOnly: true });
    const addresses = await resolvePublicIpv6(url.hostname, resolver);
    const port = Number(url.port || 443);
    endpoints.push({ name, hostname: url.hostname, port, ipv6: addresses });
    addRules(rules, name, url.hostname, port, addresses);
  }

  let redis;
  try { redis = new URL(env.IDENTITY_RATE_LIMIT_REDIS_URL ?? ''); }
  catch { fail('IDENTITY_RATE_LIMIT_REDIS_URL must be a valid rediss URL.'); }
  if (redis.protocol !== 'rediss:' || !redis.hostname || redis.hash || redis.search) {
    fail('IDENTITY_RATE_LIMIT_REDIS_URL must use rediss:// without query or fragment.');
  }
  const redisPort = Number(redis.port || 6380);
  if (!Number.isInteger(redisPort) || redisPort < 1 || redisPort > 65535) fail('Redis rate-limiter port is invalid.');
  const redisAddresses = await resolvePublicIpv6(redis.hostname, resolver);
  endpoints.push({ name: 'distributed_rate_limiter', hostname: redis.hostname, port: redisPort, ipv6: redisAddresses });
  addRules(rules, 'distributed_rate_limiter', redis.hostname, redisPort, redisAddresses);

  return Object.freeze({
    status: 'qualified-for-egress-review',
    addressFamily: 'IPv6-only',
    networkMutationPerformed: false,
    discoveryIssuerMatched: true,
    endpoints: Object.freeze(endpoints.map(item => Object.freeze(item))),
    proposedSecurityGroupEgress: Object.freeze([...rules.values()].map(rule => Object.freeze({
      ...rule,
      purposes: Object.freeze([...new Set(rule.purposes)]),
    }))),
    warning: 'DNS results are a point-in-time snapshot. Review provider IP stability and re-run before approving any security-group change.',
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  qualifyDiiProviderEgress().then(report => {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  }).catch(error => {
    process.stderr.write((error?.message || 'Provider egress qualification failed.') + '\n');
    process.exitCode = 1;
  });
}
