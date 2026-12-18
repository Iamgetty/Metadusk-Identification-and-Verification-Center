import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const serviceUnit = await readFile(resolve(root, 'deploy/systemd/metadusk-identity.service'), 'utf8');
const environmentExample = await readFile(resolve(root, 'deploy/identity.env.example'), 'utf8');
const nginxConfig = await readFile(resolve(root, 'deploy/nginx/metadusk-identity.conf.example'), 'utf8');
const dockerfile = await readFile(resolve(root, 'Dockerfile'), 'utf8');
const compose = await readFile(resolve(root, 'deploy/docker-compose.yml'), 'utf8');
const packageJson = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8'));

test('systemd unit uses a dedicated non-root account and hardened service controls', () => {
  for (const line of [
    'User=metadusk-identity',
    'Group=metadusk-identity',
    'EnvironmentFile=/etc/metadusk-identity/identity.env',
    'ExecStartPre=/usr/bin/node scripts/self-hosted-preflight.mjs',
    'ExecStart=/usr/bin/node src/index.mjs',
    'Restart=on-failure',
    'StartLimitIntervalSec=60',
    'StartLimitBurst=3',
    'ProtectKernelLogs=true',
    'ProtectHostname=true',
    'LimitCORE=0',
    'TimeoutStopSec=30',
    'NoNewPrivileges=true',
    'PrivateTmp=true',
    'ProtectSystem=strict',
    'ProtectHome=true',
    'CapabilityBoundingSet=',
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
  ]) assert.ok(serviceUnit.includes(line), 'missing systemd directive: ' + line);
  assert.equal(serviceUnit.includes('User=root'), false);
});

test('self-hosted environment example selects delegated staging and loopback', () => {
  assert.ok(environmentExample.includes('NODE_ENV=staging'));
  assert.ok(environmentExample.includes('HOST=127.0.0.1'));
  for (const name of [
    'IDENTITY_CUSTOMER_PROVIDER_MODULE',
    'IDENTITY_CUSTOMER_METADATA_STORE_MODULE',
    'IDENTITY_SIGNING_KEY_PROVIDER_MODULE',
    'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE',
  ]) assert.ok(environmentExample.includes(name + '='));
  assert.equal(environmentExample.includes('NODE_ENV=production'), false);
});

test('PostgreSQL remains optional for delegated self-hosted runtime installs', () => {
  assert.equal(packageJson.dependencies['@misskey-dev/node-http-message-signatures'], '1.1.3', 'The approved HTTP signature implementation must be pinned.');
  assert.equal(packageJson.dependencies.pg, undefined);
  assert.equal(typeof packageJson.optionalDependencies.pg, 'string', 'PostgreSQL driver must remain an optional dependency');
  assert.equal(packageJson.scripts.preflight, 'node scripts/self-hosted-preflight.mjs');
});


test('Nginx reference terminates TLS and proxies only to loopback', () => {
  for (const directive of [
    'listen 443 ssl http2;',
    'ssl_protocols TLSv1.2 TLSv1.3;',
    'server_tokens off;',
    'access_log off;',
    'client_max_body_size 16k;',
    'proxy_pass http://metadusk_identity_core;',
    'server 127.0.0.1:8788;',
    'if ($host != identity.customer.example) { return 444; }',
    'proxy_set_header Host identity.customer.example;',
    'add_header X-Content-Type-Options "nosniff" always;',
  ]) assert.ok(nginxConfig.includes(directive), 'missing Nginx control: ' + directive);
  assert.equal(nginxConfig.includes('proxy_set_header Authorization'), false);
});


test('container image runs non-root with preflight and health verification', () => {
  for (const line of [
    'FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f',
    'USER node',
    'EXPOSE 8788',
    'HEALTHCHECK',
    'scripts/verify-self-hosted-health.mjs',
    'scripts/self-hosted-preflight.mjs',
    'exec node src/index.mjs',
  ]) assert.ok(dockerfile.includes(line), 'missing Dockerfile control: ' + line);
  assert.ok(dockerfile.includes('npm ci --omit=dev'));
  assert.equal(dockerfile.includes('--omit=optional'), false, 'customer database adapter driver must be present in the self-hosted image');
  assert.ok(dockerfile.includes('COPY adapters ./adapters'));
});

test('container profile is read-only, capability-free and published only on loopback', () => {
  for (const line of [
    'HOST: 0.0.0.0',
    'IDENTITY_SELF_HOSTED_NETWORK_MODE: container',
    '127.0.0.1:8788:8788',
    'read_only: true',
    'cap_drop:',
    'no-new-privileges:true',
    'group_add:',
    'METADUSK_IDENTITY_GID',
    'pids_limit: 128',
    'stop_grace_period: 30s',
    '/etc/metadusk-identity:/etc/metadusk-identity:ro',
    'max-size: "10m"',
  ]) assert.ok(compose.includes(line), 'missing Compose control: ' + line);
});


test('systemd unit contains no duplicate directives', () => {
  const directives = serviceUnit.split('\n').map(line => line.trim()).filter(line => /^[A-Za-z][A-Za-z0-9]*=/.test(line));
  const seen = new Set();
  for (const directive of directives) {
    const key = directive.slice(0, directive.indexOf('='));
    assert.equal(seen.has(key), false, 'duplicate systemd directive: ' + key);
    seen.add(key);
  }
});
