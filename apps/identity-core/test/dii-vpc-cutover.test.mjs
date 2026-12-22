import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DII_VPC_CUTOVER,
  isExpectedDiiTarget,
  isExpectedMtsService,
  serviceFingerprint,
} from '../deploy/scripts/qualify-dii-vpc-cutover.mjs';

test('DII VPC cutover target is pinned to the dedicated host and tunnel', () => {
  assert.equal(isExpectedDiiTarget({
    service_id: DII_VPC_CUTOVER.diiServiceId,
    type: 'http',
    name: 'metadusk-dii-identity-api',
    http_port: 8789,
    host: {
      ipv4: '10.80.1.64',
      network: { tunnel_id: '47b5d02d-9106-4357-b6d2-5978cc84a4bb' },
    },
  }), true);
});

test('DII target rejects the legacy 8788 listener even on the dedicated host and tunnel', () => {\n  assert.equal(isExpectedDiiTarget({\n    service_id: DII_VPC_CUTOVER.diiServiceId,\n    type: 'http',\n    name: 'metadusk-dii-identity-api',\n    http_port: 8788,\n    host: { ipv4: DII_VPC_CUTOVER.diiHost, network: { tunnel_id: DII_VPC_CUTOVER.diiTunnelId } },\n  }), false);\n});\n\ntest('DII target rejects old combined tunnel and old container address', () => {
  assert.equal(isExpectedDiiTarget({
    service_id: DII_VPC_CUTOVER.diiServiceId,
    type: 'http',
    name: 'metadusk-dii-identity-api',
    http_port: 8788,
    host: {
      ipv4: '172.22.0.12',
      network: { tunnel_id: '2223bd35-8b99-424b-961b-7c1e32d46ffb' },
    },
  }), false);
});

test('MTS fingerprint includes exact origin, port and tunnel so cutover can detect drift', () => {
  const mts = {
    service_id: DII_VPC_CUTOVER.mtsServiceId,
    type: 'http',
    name: 'metadusk-mts-verification-api',
    http_port: 8080,
    host: {
      ipv4: '172.21.0.5',
      network: { tunnel_id: 'af419555-24b2-4349-ae43-696d2e8d7684' },
    },
  };
  const changed = structuredClone(mts);
  changed.host.ipv4 = '10.80.1.64';
  assert.equal(serviceFingerprint(mts) === serviceFingerprint(changed), false);
});

test('MTS service must match its existing origin before DII cutover is allowed', () => {
  const mts = {
    service_id: DII_VPC_CUTOVER.mtsServiceId,
    type: 'http',
    name: 'metadusk-mts-verification-api',
    http_port: 8080,
    host: {
      ipv4: '172.21.0.5',
      network: { tunnel_id: 'af419555-24b2-4349-ae43-696d2e8d7684' },
    },
  };
  assert.equal(isExpectedMtsService(mts), true);
  assert.equal(isExpectedMtsService({
    ...mts,
    host: { ipv4: '10.80.1.64', network: { tunnel_id: DII_VPC_CUTOVER.diiTunnelId } },
  }), false);
});
