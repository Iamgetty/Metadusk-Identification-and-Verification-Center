import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const auditWitness = await readFile(resolve(root, 'aws/dii-audit-witness/handler.mjs'), 'utf8');
const kmsSigner = await readFile(resolve(root, 'aws/dii-kms-signer/handler.mjs'), 'utf8');

test('DII AWS audit-witness handler does not emit application logs or write process output', () => {
  assert.doesNotMatch(auditWitness, /\bconsole\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/);
  assert.doesNotMatch(auditWitness, /\bprocess\s*\.\s*(?:stdout|stderr)\s*\.\s*write\s*\(/);
  assert.doesNotMatch(auditWitness, /\b(?:logger|log)\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/);
});

test('DII AWS KMS signer handler does not emit application logs or write process output', () => {
  assert.doesNotMatch(kmsSigner, /\bconsole\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/);
  assert.doesNotMatch(kmsSigner, /\bprocess\s*\.\s*(?:stdout|stderr)\s*\.\s*write\s*\(/);
  assert.doesNotMatch(kmsSigner, /\b(?:logger|log)\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/);
});
