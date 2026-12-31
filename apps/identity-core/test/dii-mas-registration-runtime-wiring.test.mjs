import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('first-party MAS registration runtime forwards the tenant/client authorizer and State Authority subject status service', async () => {
  const source = await readFile(new URL('../src/index.mjs', import.meta.url), 'utf8');
  const start = source.indexOf('const runtime = createDiiMasRegistrationHttpRuntime({');
  assert.notEqual(start, -1, 'registration runtime composition must exist');
  const end = source.indexOf('\n  });', start);
  assert.notEqual(end, -1, 'registration runtime composition must be closed');
  const composition = source.slice(start, end);
  assert.match(composition, /authorizeOperation:\s*provider\.authorizeOperation/);
  assert.match(composition, /subjectReferenceStatusService:\s*provider\.subjectReferenceStatusService/);
});
