import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const script = await readFile(
  resolve(import.meta.dirname, '../deploy/scripts/deploy-dii-first-party-production.sh'),
  'utf8',
);

test('first-party deployment is isolated from delegated and TradeMate deployment files', () => {
  assert.match(script, /docker-compose\.first-party-production\.yml/);
  assert.match(script, /docker-compose\.first-party-egress-production\.yml/);
  assert.doesNotMatch(script, /docker-compose\.production\.yml/);
  assert.doesNotMatch(script, /dii-db-egress/);
  assert.ok(script.includes('DII_EGRESS_DATABASE_MODE: "disabled"'));
});

test('first-party deployment pins image and exact source commit to the dedicated eu-north-1 ECR repository', () => {
  assert.ok(script.includes('metadusk/dii-production@sha256:'));
  assert.match(script, /eu-north-1/);
  assert.match(script, /DII_SOURCE_COMMIT/);
  assert.match(script, /\^\[a-f0-9\]\{40\}\$/);
  assert.ok(script.includes('[[ "$BIND_ADDRESS" == "10.80.1.64" ]]'));
});

test('first-party deployment verifies exact runtime/egress role and key allowlist parity', () => {
  assert.ok(script.includes('IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN IDENTITY_AWS_WORKLOAD_ISSUER IDENTITY_AWS_WORKLOAD_KMS_KEY_ID IDENTITY_AWS_WORKLOAD_KMS_KID'));
  assert.ok(script.includes('IDENTITY_KMS_ACTIVE_KEY_ID IDENTITY_KMS_NEXT_KEY_ID IDENTITY_AWS_WORKLOAD_KMS_KEY_ID'));
  assert.ok(script.includes('TRADEMATE_RDS_(HOST|PORT|PROXY_PORT)'));
  assert.ok(script.includes('DII_EGRESS_DATABASE_MODE=disabled'));
});


test('first-party deployment verifies provenance and SBOM before pulling the image', () => {
  const provenance = script.indexOf('gh attestation verify "$IMAGE_URI"');
  const sbom = script.indexOf('--predicate-type https://spdx.dev/Document/v2.3');
  const pull = script.indexOf('docker pull "$IMAGE"');
  assert.ok(provenance >= 0 && sbom > provenance && pull > sbom);
  assert.ok(script.includes('--source-ref refs/heads/main'));
  assert.match(script, /--source-digest "\$SOURCE_COMMIT"/);
});

test('first-party deployment is dry-run by default and separately approved for apply', () => {
  assert.match(script, /MODE="\$\{1:---check\}"/);
  assert.match(script, /DII_FIRST_PARTY_DEPLOY_APPROVED=true/);
  assert.match(script, /IDENTITY_PRODUCTION_RELEASE_APPROVED=true/);
  assert.match(script, /CHECK ONLY: no image pull, container change, service restart, or route change was performed/);
});

test('first-party deployment runs preflight and real provider qualification before API activation', () => {
  const preflight = script.indexOf('scripts/self-hosted-preflight.mjs');
  const egress = script.indexOf('up -d dii-first-party-aws-egress');
  const qualification = script.indexOf('scripts/qualify-first-party-production.mjs');
  const identity = script.indexOf('up -d identity-first-party');
  assert.ok(preflight >= 0 && egress > preflight && qualification > egress && identity > qualification);
  assert.match(script, /IDENTITY_PRODUCTION_RELEASE_APPROVED=false/);
  assert.ok(script.includes('/health/ready'));
});

test('first-party deployment does not modify Cloudflare or shared MTS routing', () => {
  assert.doesNotMatch(script, /cloudflareRequest|api\\.cloudflare\\.com|VPC_SERVICE_CUTOVER|MTS_BACKEND|wrangler/i);
  assert.match(script, /No Cloudflare VPC service, Worker binding, route, DNS or public traffic was changed/);
});

test('first-party deployment helper has valid Bash syntax', () => {
  const result = spawnSync('bash', ['-n', resolve(import.meta.dirname, '../deploy/scripts/deploy-dii-first-party-production.sh')], {
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr || 'bash -n failed');
});
