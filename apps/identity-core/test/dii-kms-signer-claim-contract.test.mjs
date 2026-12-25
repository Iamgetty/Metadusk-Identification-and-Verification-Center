import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const source = await readFile(resolve(import.meta.dirname, '../aws/dii-kms-signer/handler.mjs'), 'utf8');

test('KMS signer accepts only the two versioned audit proof claim shapes', () => {
  assert.match(source, /claims\.version !== 1/);
  assert.match(source, /claims\.keyId !== kid/);
  assert.match(source, /claims\.tenantId/);
  assert.match(source, /claimNames === 'digest,issuedAt,keyId,receiptId,tenantId,version'/);
  assert.match(source, /claimNames === 'issuedAt,keyId,rootHash,tenantId,treeSize,version'/);
  assert.match(source, /claims\.treeSize >= 1/);
  assert.match(source, /claims\.receiptId/);
  assert.match(source, /claims\.digest/);
  assert.match(source, /claims\.rootHash/);
});

test('KMS signer validates the compact JWS separator and rejects unexpected header fields', () => {
  assert.match(source, /\[A-Za-z0-9_-\]\+\\\.\[A-Za-z0-9_-\]\+/);
  assert.match(source, /Object\.keys\(header\)\.some/);
});
