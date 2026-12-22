import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const unit = await readFile(new URL('../deploy/systemd/cloudflared-dii.service', import.meta.url), 'utf8');
const installer = await readFile(new URL('../deploy/scripts/install-cloudflare-tunnel-credential.sh', import.meta.url), 'utf8');
const attach = await readFile(new URL('../deploy/scripts/attach-dii-cloudflared-private-network.sh', import.meta.url), 'utf8');

test('DII production tunnel uses a pinned hardened IPv6 cloudflared container', () => {
  assert.match(unit, /cloudflare\/cloudflared@sha256:[a-f0-9]{64}/);
  assert.match(unit, /--network metadusk-dii-ipv6-egress/);
  assert.match(unit, /--edge-ip-version 6/);
  assert.match(unit, /--volume \/etc\/cloudflared-dii:\/run\/secrets:ro,Z/);
  assert.match(unit, /--read-only/);
  assert.match(unit, /--cap-drop ALL/);
  assert.match(unit, /--security-opt no-new-privileges:true/);
  assert.match(unit, /--pids-limit 64/);
  assert.match(unit, /--memory 128m/);
  assert.match(unit, /--token-file \/run\/secrets\/token/);
  assert.match(unit, /ReadWritePaths=\/etc\/cloudflared-dii/);
  assert.doesNotMatch(unit, /--network host/);
  assert.doesNotMatch(unit, /^NoNewPrivileges=true$/m);
  assert.match(unit, /attach-dii-cloudflared-private-network\.sh/);
  assert.doesNotMatch(unit, /\/usr\/bin\/cloudflared/);
});

test('DII tunnel attach helper waits for the private production network and container', () => {
  assert.match(attach, /metadusk-dii-production/);
  assert.match(attach, /docker network connect/);
  assert.match(attach, /\.State\.Running/);
});

test('DII tunnel credential installer fetches the exact secret and writes root-only token', () => {
  assert.match(installer, /metadusk\/dii\/production\/cloudflare-tunnel-token/);
  assert.match(installer, /secretsmanager get-secret-value/);
  assert.match(installer, /install -o root -g root -m 0400/);
  assert.match(installer, /rstrip\(b"\\r\\n"\)/);
  assert.doesNotMatch(installer, /echo .*token|cat .*token/i);
});
