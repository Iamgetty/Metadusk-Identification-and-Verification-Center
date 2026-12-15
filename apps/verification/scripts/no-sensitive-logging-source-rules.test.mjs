import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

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
  assert.match(writes[0], /^\s*\`Metadusk Identity service listening on \$\{host\}:\$\{port\}\\\\n\`\s*$/);
});

test('parser parent keeps stderr discarded and passes no request context in child environment', () => {
  assertNoApplicationLogger(parserParent, 'parser parent');
  assert.match(parserParent, /stdio:\s*\['pipe',\s*'pipe',\s*'ignore'\]/);
  assert.match(parserParent, /env:\s*\{\s*LANG:\s*'C',\s*TZ:\s*'UTC'\s*\}/);
  assert.doesNotMatch(parserParent, /\bprocess\s*\.\s*(?:stdout|stderr)\s*\.\s*write\s*\(/);
});

test('parser child stdout is restricted to its one-byte result protocol', () => {
  assertNoApplicationLogger(parserChild, 'parser child');
  assert.equal((parserChild.match(/process\.stdout\.write\s*\(/g) ?? []).length, 1, 'parser child may emit only one result');
  assert.match(parserChild, /process\.stdout\.write\(valid \? '1' : '0', \(\) => process\.exit\(0\)\);/);
  assert.doesNotMatch(parserChild, /\b(?:console|logger)\s*\./);
});

const parserSupervisor = source('src/evidence-parser-supervisor.ts');
const edgeGateway = source('../../identity-core/src/cloudflare-worker.mjs');
const edgeSigningWorker = source('../../identity-core/src/cloudflare-signing-worker.mjs');

test('isolated parser supervisor does not emit diagnostics or request material', () => {
  assertNoApplicationLogger(parserSupervisor, 'parser supervisor');
  assert.doesNotMatch(parserSupervisor, /\\bprocess\\s*\\.\\s*(?:stdout|stderr)\\s*\\.\\s*write\\s*\\(/);
  assert.match(parserSupervisor, /stdio:\\s*\\['pipe',\\s*'pipe',\\s*'ignore'\\]/);
  assert.match(parserSupervisor, /env:\\s*\\{\\s*LANG:\\s*'C',\\s*TZ:\\s*'UTC'\\s*\\}/);
});

test('shared Cloudflare gateway and signing worker contain no application logging sinks', () => {
  assertNoApplicationLogger(edgeGateway, 'shared Cloudflare gateway');
  assertNoApplicationLogger(edgeSigningWorker, 'Cloudflare signing worker');
  for (const [sourceText, label] of [[edgeGateway, 'shared Cloudflare gateway'], [edgeSigningWorker, 'Cloudflare signing worker']]) {
    assert.doesNotMatch(sourceText, /\\bprocess\\s*\\.\\s*(?:stdout|stderr)\\s*\\.\\s*write\\s*\\(/, label + ' must not write process diagnostics');
    assert.doesNotMatch(sourceText, /\\b(?:logger|console)\\s*\\.[\\s\\S]{0,160}\\b(?:request\\.url|request\\.headers|request\\.body|authorization|signingInput|error\\.stack)\\b/, label + ' must not emit request or signing material');
  }
  assert.match(edgeGateway, /catch\\s*\\{\\s*return\\s+json\\(\\{error:isMts\\?\"mts_backend_unavailable\":\"dii_backend_unavailable\"/);
  assert.doesNotMatch(edgeGateway, /catch\\s*\\([^)]*\\)\\s*\\{[^}]*error\\.(?:message|stack)/);
});
