import { open, mkdir } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveInstallationPlan } from './installation-plan-selector.mjs';

export function buildInstallationConfiguration(planId, _settings = {}) {
  const selection = resolveInstallationPlan(planId);
  if (selection.installationMode !== 'standalone') {
    throw new Error('This installation mode has no released configuration generator.');
  }
  throw Object.assign(
    new Error('Standalone no-database production configuration is blocked until full identity, MFA/recovery, OAuth/OIDC, revocation and audit parity is implemented and conformance-tested.'),
    { code: 'STANDALONE_PARITY_NOT_QUALIFIED' },
  );
}

export async function writeInstallationConfiguration(outputPath, content) {
  if (typeof outputPath !== 'string' || !isAbsolute(outputPath)) {
    throw new Error('Output path must be absolute.');
  }
  const destination = resolve(outputPath);
  await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
  const handle = await open(destination, 'wx', 0o600);
  try {
    await handle.writeFile(content, { encoding: 'utf8' });
    await handle.sync();
  } finally {
    await handle.close();
  }
  return destination;
}

function readOption(argv, name) {
  const index = argv.indexOf(name);
  if (index < 0 || !argv[index + 1] || argv[index + 1].startsWith('--')) {
    throw new Error('Missing value for ' + name + '.');
  }
  return argv[index + 1];
}

async function main(argv) {
  const planId = readOption(argv, '--plan');
  const issuer = readOption(argv, '--issuer');
  const audiences = readOption(argv, '--audiences');
  const output = readOption(argv, '--output');
  const configuration = buildInstallationConfiguration(planId, { issuer, audiences });
  const destination = await writeInstallationConfiguration(output, configuration.content);
  process.stdout.write('Generated non-secret ' + configuration.installationMode +
    ' configuration draft at ' + destination + '. Release approval remains disabled.\n');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch(error => {
    process.stderr.write('DII configuration generation failed: ' + error.message + '\n');
    process.exitCode = 1;
  });
}
