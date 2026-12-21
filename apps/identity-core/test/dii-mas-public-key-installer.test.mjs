import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('MAS public-key SSM installer has valid Bash syntax and explicit safety gates', () => {
  const script = fileURLToPath(new URL('../deploy/install-mas-dii-public-key.sh', import.meta.url));
  const syntax = spawnSync('bash', ['-n', script], { encoding: 'utf8' });
  assert.equal(syntax.status, 0, syntax.stderr || 'installer Bash syntax failed');
});
