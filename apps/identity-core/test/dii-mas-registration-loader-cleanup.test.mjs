import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('MAS registration provider resources close when runtime composition fails', async () => {
  const source = await readFile(new URL('../src/index.mjs', import.meta.url), 'utf8');
  const start = source.indexOf('async function loadDiiMasRegistrationRuntime(');
  const end = source.indexOf('\nasync function loadDiiMasAuthorizationRuntime(', start);
  assert.notEqual(start, -1, 'registration runtime loader must exist');
  assert.notEqual(end, -1, 'registration runtime loader must have a clear boundary');
  const loader = source.slice(start, end);

  assert.match(loader, /const provider = await factory\(\{ env: process\.env \}\);\s*let server;\s*try \{/);
  assert.match(loader, /finally \{\s*if \(typeof provider\.close === 'function'\) await provider\.close\(\);\s*\}/);
  assert.match(loader, /catch \(error\) \{\s*try \{\s*if \(server\?\.listening\)/);
  assert.match(loader, /if \(typeof provider\?\.close === 'function'\) await provider\.close\(\);\s*\}\s*throw error;/);
});

test('MAS registration provider closes even when listener shutdown fails', async () => {
  const source = await readFile(new URL('../src/index.mjs', import.meta.url), 'utf8');
  const start = source.indexOf('async function loadDiiMasRegistrationRuntime(');
  const end = source.indexOf('\nasync function loadDiiMasAuthorizationRuntime(', start);
  const loader = source.slice(start, end);
  assert.match(loader, /close: async \(\) => \{\s*try \{\s*if \(server\.listening\) await new Promise[\s\S]*?\}\s*finally \{\s*if \(typeof provider\.close === 'function'\) await provider\.close\(\);\s*\}\s*\}/);
});
