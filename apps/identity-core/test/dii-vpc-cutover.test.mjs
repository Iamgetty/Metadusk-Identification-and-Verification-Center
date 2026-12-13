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
    http_port: 8788,
    host: {
      ipv4: '10.82.7.98',
      network: { tunnel_id: '47b5d02d-9106-4357-b6d2-5978cc84a4bb' },
    },
  }), true);
});

test('DII target rejects old combined tunnel and old container address', () => {
  assert.equal(isExpectedDiiTarget({
    service_id: DII_VPC_CUTOVER.diiServiceId,
    type: 'http',
    name: 'metadusk-dii-identity-api',
    http_port: 8788,
    host: {
      ipv4: '172.22.0.10',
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
      network: { tunnel_id: '2223bd35-8b99-424b-961b-7c1e32d46ffb' },
    },
  };
  const changed = structuredClone(mts);
  changed.host.ipv4 = '10.82.7.98';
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
      network: { tunnel_id: '2223bd35-8b99-424b-961b-7c1e32d46ffb' },
    },
  };
  assert.equal(isExpectedMtsService(mts), true);
  assert.equal(isExpectedMtsService({
    ...mts,
    host: { ipv4: '10.82.7.98', network: { tunnel_id: DII_VPC_CUTOVER.diiTunnelId } },
  }), false);
});
