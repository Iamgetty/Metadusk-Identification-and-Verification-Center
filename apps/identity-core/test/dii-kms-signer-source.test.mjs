import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const source = await readFile(resolve(import.meta.dirname, '../aws/dii-kms-signer/handler.mjs'), 'utf8');

test('KMS signer validates audit tenant syntax and exact claim schemas', () => {
  assert.ok(source.includes("! /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(claims.tenantId)"));
  assert.match(source, /claims\.version !== 1/);
  assert.match(source, /claims\.keyId !== kid/);
  assert.match(source, /keys === 'digest,issuedAt,keyId,receiptId,tenantId,version'/);
  assert.match(source, /keys === 'issuedAt,keyId,rootHash,tenantId,treeSize,version'/);
  assert.match(source, /claims\.treeSize >= 1/);
  assert.match(source, /\^\[a-f0-9\]\{64\}\$/);
  assert.match(source, /Object\.keys\(header\)\.some/);
});

test('KMS signer refreshes its authorization token cache after a bounded interval', () => {
  assert.match(source, /let tokenCacheExpiresAt = 0/);
  assert.match(source, /Date\.now\(\) < tokenCacheExpiresAt/);
  assert.match(source, /tokenCacheExpiresAt = Date\.now\(\) \+ 60_000/);
});
