import test from 'node:test';
import assert from 'node:assert/strict';
import { createExpiringSecretCache } from '../aws/dii-kms-signer/secret-cache.mjs';

test('signer secret cache refreshes after its TTL', async () => {
  let time = 1_000;
  let reads = 0;
  const cache = createExpiringSecretCache({ ttlMs: 60_000, now: () => time, load: async () => 'synthetic-token-' + (++reads) });
  assert.equal(await cache.get(), 'synthetic-token-1');
  time += 59_999;
  assert.equal(await cache.get(), 'synthetic-token-1');
  assert.equal(reads, 1);
  time += 1;
  assert.equal(await cache.get(), 'synthetic-token-2');
  assert.equal(reads, 2);
});

test('signer secret cache shares concurrent refreshes', async () => {
  let reads = 0;
  let release;
  const cache = createExpiringSecretCache({ load: () => {
    reads += 1;
    return new Promise(resolve => { release = resolve; });
  }});
  const first = cache.get();
  const second = cache.get();
  await Promise.resolve();
  assert.equal(reads, 1);
  release('synthetic-token');
  assert.equal(await first, 'synthetic-token');
  assert.equal(await second, 'synthetic-token');
});

test('signer secret cache does not serve an expired value after refresh failure', async () => {
  let time = 0;
  let fail = false;
  const cache = createExpiringSecretCache({ ttlMs: 1_000, now: () => time, load: async () => {
    if (fail) throw new Error('synthetic secret manager failure');
    return 'synthetic-token';
  }});
  assert.equal(await cache.get(), 'synthetic-token');
  time = 1_000;
  fail = true;
  await assert.rejects(cache.get(), /synthetic secret manager failure/);
});
