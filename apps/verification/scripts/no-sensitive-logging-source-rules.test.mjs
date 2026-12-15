import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('../', import.meta.url);
const source = (path) => readFileSync(new URL(path, root), 'utf8');

const server = source('src/server.ts');
const parserParent = source('src/evidence-validation-process.ts');
const parserChild = source('src/evidence-validation-child.ts');

function assertNoApplicationLogger(sourceText, label) {
  assert.doesNotMatch(sourceText, /\bconsole\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/, label + ' must not write through console logging APIs');
  assert.doesNotMatch(sourceText, /\b(?:logger|log)\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/, label + ' must not write through logger objects');
  assert.doesNotMatch(sourceText, /\bprocess\s*\.\s*stderr\s*\.\s*write\s*\(/, label + ' must not write diagnostic data to stderr');
}

test('verification HTTP server contains no application logging sink', () => {
  assertNoApplicationLogger(server, 'verification server');
  // Request and provider material must not be added to diagnostics by accident.
  assert.doesNotMatch(server, /\b(?:console|logger|log)\s*\.[\s\S]{0,160}\b(?:request\.(?:url|headers|rawHeaders)|tenantId|identity|authorization|body|callbackRelay|error\.stack)\b/);
});

test('verification server stdout is limited to its fixed startup notice', () => {
  const writes = [...server.matchAll(/process\.stdout\.write\s*\(([\s\S]*?)\)/g)].map(match => match[1]);
  assert.equal(writes.length, 1, 'only the existing startup notice may write to stdout');
  assert.match(writes[0], /^\s*`Metadusk Identity service listening on \$\{host\}:\$\{port\}\\\\n`\s*$/);
});

test('parser parent keeps stderr discarded and passes no request context in child environment', () => {
  assertNoApplicationLogger(parserParent, 'parser parent');
  assert.match(parserParent, /stdio:\s*\['pipe',\s*'pipe',\s*'ignore'\]/);
  assert.match(parserParent, /env:\s*\{\s*LANG:\s*'C',\s*TZ:\s*'UTC'\s*\}/);
  assert.doesNotMatch(parserParent, /\bprocess\s*\.\s*(?:stdout|stderr)\s*\.\s*write\s*\(/);
});

test('parser child stdout is restricted to its one-byte result protocol', () => {
  assertNoApplicationLogger(parserChild, 'parser child');
  const writes = [...parserChild.matchAll(/process\.stdout\.write\s*\(([\s\S]*?)\)/g)].map(match => match[1]);
  assert.equal(writes.length, 1, 'parser child may emit only one result');
  assert.match(writes[0], /^\s*valid\s*\?\s*'1'\s*:\s*'0'\s*,\s*\(\)\s*=>\s*process\.exit\(0\)\s*$/);
  assert.doesNotMatch(parserChild, /\b(?:console|logger)\s*\./);
});
