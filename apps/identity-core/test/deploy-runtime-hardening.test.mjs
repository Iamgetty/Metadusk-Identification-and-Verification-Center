import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const servicePath = fileURLToPath(new URL('../deploy/systemd/metadusk-identity.service', import.meta.url));
const proxyPath = fileURLToPath(new URL('../deploy/nginx/metadusk-identity.conf.example', import.meta.url));
const limitsPath = fileURLToPath(new URL('../deploy/nginx/metadusk-identity-rate-limits.conf.example', import.meta.url));
const composePath = fileURLToPath(new URL('../deploy/docker-compose.yml', import.meta.url));

test('systemd identity service has bounded resources and least-privilege isolation', async () => {
  const service = await readFile(servicePath, 'utf8');
  for (const directive of [
    'User=metadusk-identity',
    'Group=metadusk-identity',
    'NoNewPrivileges=true',
    'PrivateTmp=true',
    'PrivateDevices=true',
    'ProtectSystem=strict',
    'ProtectHome=true',
    'ProtectProc=invisible',
    'ProcSubset=pid',
    'ProtectKernelLogs=true',
    'CapabilityBoundingSet=',
    'AmbientCapabilities=',
    'RestrictSUIDSGID=true',
    'RestrictNamespaces=true',
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
    'SystemCallArchitectures=native',
    'MemoryHigh=768M',
    'MemoryMax=1G',
    'MemorySwapMax=0',
    'CPUQuota=200%',
    'TasksMax=128',
    'LimitNPROC=128',
    'LimitNOFILE=4096',
    'LimitCORE=0',
    'OOMPolicy=kill',
    'UMask=0077',
  ]) assert.ok(service.includes(directive), `Missing systemd hardening directive: ${directive}`);
  assert.doesNotMatch(service, /^IPAddressAllow=/m);
});

test('Nginx proxy enforces TLS, security headers, request limits and no disk buffering', async () => {
  const proxy = await readFile(proxyPath, 'utf8');
  for (const directive of [
    'access_log off;',
    'ssl_protocols TLSv1.2 TLSv1.3;',
    'ssl_session_tickets off;',
    'client_max_body_size 16k;',
    'client_header_timeout 10s;',
    'client_body_timeout 10s;',
    'X-Content-Type-Options "nosniff"',
    'X-Frame-Options "DENY"',
    'Referrer-Policy "no-referrer"',
    'Content-Security-Policy',
    'Permissions-Policy',
    'limit_req zone=metadusk_identity_per_ip',
    'limit_conn metadusk_identity_connections',
    'proxy_cache off;',
    'proxy_buffering off;',
    'proxy_request_buffering off;',
    'proxy_max_temp_file_size 0;',
    'proxy_set_header X-Forwarded-For $remote_addr;',
  ]) assert.ok(proxy.includes(directive), `Missing Nginx hardening directive: ${directive}`);
  assert.doesNotMatch(proxy, /proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for/);
});

test('Nginx rate-limit zones are defined outside server context', async () => {
  const limits = await readFile(limitsPath, 'utf8');
  assert.match(limits, /limit_req_zone \$binary_remote_addr zone=metadusk_identity_per_ip:10m rate=30r\/s;/);
  assert.match(limits, /limit_conn_zone \$binary_remote_addr zone=metadusk_identity_connections:10m;/);
  assert.match(limits, /limit_req_status 429;/);
  assert.match(limits, /limit_conn_status 429;/);
});

test('container profile retains read-only root, dropped capabilities and private loopback publish', async () => {
  const compose = await readFile(composePath, 'utf8');
  assert.ok(compose.includes('127.0.0.1:8788:8788'));
  assert.ok(compose.includes('read_only: true'));
  assert.ok(compose.includes('cap_drop:\n      - ALL'));
  assert.ok(compose.includes('no-new-privileges:true'));
  assert.ok(compose.includes('/tmp:rw,noexec,nosuid'));
  assert.ok(compose.includes('pids_limit: 128'));
  assert.ok(compose.includes('mem_limit: 1g'));
  assert.ok(compose.includes('memswap_limit: 1g'));
  assert.ok(compose.includes('cpus: 2.0'));
  assert.ok(compose.includes('nofile:\n        soft: 4096\n        hard: 4096'));
});

const firstPartyEnvPath = fileURLToPath(new URL('../deploy/identity-metadusk.env.example', import.meta.url));
const firstPartyEnvAlternatePath = fileURLToPath(new URL('../deploy/identity.metadusk.env.example', import.meta.url));

test('first-party staging templates use Metadusk Identity audience and no legacy MCS identity endpoint', async () => {
  const [primary, alternate] = await Promise.all([
    readFile(firstPartyEnvPath, 'utf8'),
    readFile(firstPartyEnvAlternatePath, 'utf8'),
  ]);
  for (const [name, content] of [['primary', primary], ['alternate', alternate]]) {
    assert.match(content, /^IDENTITY_AUTHORITY=metadusk$/m, name);
    assert.match(content, /^IDENTITY_PERSISTENCE=postgres$/m, name);
    assert.match(content, /^IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true$/m, name);
    assert.match(content, /^IDENTITY_TOKEN_AUDIENCES=metadusk-platform$/m, name);
    assert.doesNotMatch(content, /mcs\.metadusk\.example|MCS Security/i, name);
  }
});


const firstPartyDockerfilePath = fileURLToPath(new URL('../Dockerfile.metadusk', import.meta.url));
const firstPartyComposePath = fileURLToPath(new URL('../deploy/docker-compose.metadusk.yml', import.meta.url));

test('first-party DII staging image uses the fixed-destination Resend relay without direct DII egress', async () => {
  const [dockerfile, compose] = await Promise.all([
    readFile(firstPartyDockerfilePath, 'utf8'),
    readFile(firstPartyComposePath, 'utf8'),
  ]);
  assert.ok(dockerfile.includes('npm ci --omit=dev --no-audit --no-fund'));
  assert.ok(!dockerfile.includes('--omit=optional'));
  assert.ok(dockerfile.includes('IDENTITY_AUTHORITY=metadusk'));
  assert.ok(dockerfile.includes('IDENTITY_PERSISTENCE=postgres'));
  assert.ok(dockerfile.includes('COPY migrations ./migrations'));
  assert.ok(compose.includes('dockerfile: Dockerfile.metadusk'));
  assert.ok(compose.includes('IDENTITY_AUTHORITY: metadusk'));
  assert.ok(compose.includes('IDENTITY_PERSISTENCE: postgres'));
  assert.ok(compose.includes('IDENTITY_AUTO_MIGRATE: "true"'));
  assert.ok(!compose.includes('127.0.0.1:8788:8788'));
  assert.ok(!compose.includes('127.0.0.1:8025:8025'));
  assert.ok(compose.includes('read_only: true'));
  assert.ok(compose.includes('cap_drop:\n      - ALL'));
  assert.ok(compose.includes('no-new-privileges:true'));
  assert.ok(compose.includes('memswap_limit: 512m'));
  assert.ok(compose.includes('mem_limit: 512m'));
  assert.ok(compose.includes('cpus: 1.0'));
  assert.ok(compose.includes('image: postgres:17-alpine'));
  assert.ok(compose.includes('container_name: metadusk-dii-postgres'));
  assert.ok(compose.includes('container_name: metadusk-dii-email-egress'));
  assert.ok(!compose.includes('container_name: metadusk-dii-mailpit'));
  const identityService = compose.match(/  identity:\\n([\\s\\S]*?)(?=\\n  [a-z-]+:|\\nnetworks:)/)?.[1] ?? '';
  assert.ok(identityService.includes('IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE: builtin:cloudflare-relay'));
  assert.match(identityService, /networks:\\n      - identity-private/);
  assert.doesNotMatch(identityService, /identity-egress/);
  assert.ok(compose.includes('internal: true'));
  assert.ok(compose.includes('IDENTITY_STAGING_SIGNING_PRIVATE_KEY_FILE'));
  assert.ok(compose.includes('container_name: metadusk-dii-staging-bootstrap'));
  assert.ok(compose.includes('network_mode: none'));
  assert.ok(compose.includes('POSTGRES_PASSWORD_FILE: /run/metadusk-secrets/db-password'));
  assert.ok(compose.includes('service_completed_successfully'));
});

const firstPartyStartupPath = fileURLToPath(new URL('../scripts/start-metadusk-staging.sh', import.meta.url));

test('first-party durable staging does not load legacy local database or MFA secrets', async () => {
  const startup = await readFile(firstPartyStartupPath, 'utf8');
  assert.ok(startup.includes('IDENTITY_STAGING_DURABLE:-false'));
  assert.ok(startup.includes('!= "true"'));
  assert.ok(startup.includes('node scripts/self-hosted-preflight.mjs'));
  assert.ok(startup.includes('exec node src/index.mjs'));
});
