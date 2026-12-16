import { open } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveInstallationPlan } from './installation-plan-selector.mjs';

function canonicalHttpsUrl(value, label) {
  let url;
  try { url = new URL(value); } catch { throw new Error(label + ' must be a valid HTTPS URL.'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password ||
      url.search || url.hash || value !== url.toString().replace(/\/$/, '')) {
    throw new Error(label + ' must be a canonical HTTPS URL without credentials, query or fragment.');
  }
  return url.toString().replace(/\/$/, '');
}

function validateAudience(value) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('At least one token audience is required.');
  const audiences = value.split(',').map(item => item.trim());
  if (audiences.some(item => !item || item.length > 512 || /[\r\n\0]/.test(item) || /^(replace|inject|placeholder|todo)/i.test(item))) {
    throw new Error('Token audiences must be non-placeholder values of at most 512 characters.');
  }
  return [...new Set(audiences)].join(',');
}

function quote(value) {
  return /^[A-Za-z0-9_./:@,+-]+$/.test(value) ? value : "'" + value.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
}

export function buildInstallationConfiguration(planId, settings = {}) {
  const selection = resolveInstallationPlan(planId);
  if (selection.installationMode !== 'standalone') {
    throw new Error('This installation mode has no released configuration generator.');
  }
  throw Object.assign(
    new Error('Standalone production configuration is blocked until full no-database identity, MFA/recovery, OAuth/OIDC, revocation, audit and privacy parity is implemented and conformance-qualified.'),
    { code: 'STANDALONE_PARITY_NOT_QUALIFIED' },
  );
  const issuer = canonicalHttpsUrl(settings.issuer, 'Issuer');
  const audiences = validateAudience(settings.audiences);
  const lines = [
    '# Generated DII standalone configuration draft.',
    '# Release approval is deliberately false; this file cannot authorize production.',
    '# Volatile state is lost on restart. OAuth/OIDC issuance, JWKS and federation are disabled.',
    'NODE_ENV=production',
    'IDENTITY_RUNTIME_PROFILE=standalone',
    'IDENTITY_PRODUCTION_RELEASE_APPROVED=false',
    'IDENTITY_PRODUCTION_RELEASE_ID=qualification-only',
    'IDENTITY_AUTHORITY=customer',
    'IDENTITY_PERSISTENCE=memory',
    'IDENTITY_AUTO_MIGRATE=false',
    'IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE=true',
    'IDENTITY_STANDALONE_SINGLE_INSTANCE=true',
    'IDENTITY_SELF_HOSTED_NETWORK_MODE=container',
    'IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true',
    'HOST=0.0.0.0',
    'PORT=8788',
    'IDENTITY_ISSUER=' + quote(issuer),
    'IDENTITY_TOKEN_AUDIENCES=' + quote(audiences),
    '',
  ];
  return Object.freeze({
    planId: selection.planId,
    installationMode: selection.installationMode,
    releaseApproved: false,
    containsSecrets: false,
    content: lines.join('\n'),
  });
}

export async function writeInstallationConfiguration(outputPath, content) {
  if (typeof outputPath !== 'string' || !isAbsolute(outputPath)) {
    throw new Error('Output path must be absolute.');
  }
  const destination = resolve(outputPath);
  await (await import('node:fs/promises')).mkdir(dirname(destination), { recursive: true, mode: 0o700 });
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
