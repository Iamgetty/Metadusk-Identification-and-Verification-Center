import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const documentPath = fileURLToPath(new URL('../deploy/ssm/DII-ReadOnly-Observability-Qualification-Document.json', import.meta.url));
const document = JSON.parse(readFileSync(documentPath, 'utf8'));

test('DII observability SSM document is fixed and has no arbitrary parameters', () => {
  assert.equal(document.schemaVersion, '2.2');
  assert.equal(document.parameters, undefined);
  assert.equal(document.mainSteps.length, 1);
  assert.equal(document.mainSteps[0].action, 'aws:runShellScript');
});

test('DII observability SSM inventory reports only sanitized runtime metadata', () => {
  const commands = document.mainSteps[0].inputs.runCommand;
  const source = commands.join('\n').toLowerCase();
  assert.ok(commands.length >= 10);
  assert.match(source, /docker info/);
  assert.match(source, /docker inspect/);
  assert.match(source, /log_driver=/);
  assert.match(source, /cloudflared-dii\.service/);
  assert.match(source, /standardoutput/);
  assert.match(source, /standarderror/);
  assert.match(source, /systemd-analyze cat-config/);
  assert.match(source, /journalctl --disk-usage/);
  assert.match(source, /rsyslog/);
  assert.match(source, /amazon-cloudwatch-agent/);
  assert.equal(source.includes('{{'), false, 'SSM must not parse Docker Go-template braces as parameters');
  assert.equal(source.includes('}}'), false, 'SSM must not parse Docker Go-template braces as parameters');

  for (const forbidden of [
    'docker logs',
    'journalctl -u',
    'journalctl --no-pager',
    'printenv',
    'env',
    'secretsmanager',
    'get-parameter',
    'cat /etc/metadusk-dii',
    'cat /etc/cloudflared-dii',
    'systemctl restart',
    'systemctl stop',
    'docker restart',
    'docker rm',
    'docker compose up',
    'curl ',
    'wget ',
    'rm -rf',
  ]) {
    assert.equal(source.includes(forbidden), false, `unexpected command fragment: ${forbidden}`);
  }
});
