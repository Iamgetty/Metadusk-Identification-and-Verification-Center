import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, chmod, unlink } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';

const execFileAsync = promisify(execFile);
export const DII_STATE_AUTHORITY_URL_PARAMETER = '/metadusk/dii/production/state-authority-url';
export const DII_STATE_AUTHORITY_TOKEN_PARAMETER = '/metadusk/dii/production/state-authority-token';
export const DII_STATE_AUTHORITY_EXPECTED_ORIGIN = 'https://metadusk-dii-edge.metadusk.workers.dev';

function validToken(value) {
  return typeof value === 'string' && value.length >= 32 && value.length <= 4096 &&
    value.trim() === value && !value.includes(String.fromCharCode(10)) &&
    !value.includes(String.fromCharCode(13)) && !value.includes(String.fromCharCode(0));
}

function parameterValue(document) {
  const value = document?.Parameter?.Value;
  if (typeof value !== 'string') throw new Error('Parameter Store response is invalid.');
  return value;
}

async function readSsmParameter(name, { region, execFileImpl }) {
  try {
    const { stdout } = await execFileImpl('aws', [
      '--endpoint-url', 'https://ssm.' + region + '.api.aws',
      'ssm', 'get-parameter', '--name', name, '--with-decryption',
      '--region', region, '--output', 'json',
    ], { encoding: 'utf8', timeout: 15000, maxBuffer: 16384, windowsHide: true });
    return parameterValue(JSON.parse(stdout));
  } catch {
    throw new Error('DII State Authority configuration could not be loaded from Parameter Store.');
  }
}

async function ensurePrivateDirectory(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const stat = await lstat(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0 ||
      (typeof process.getuid === 'function' && stat.uid !== process.getuid())) {
    throw new Error('DII State Authority secret directory permissions are invalid.');
  }
  await chmod(directory, 0o700);
}

async function atomicWrite(path, value, mode) {
  const temporary = join(dirname(path), '.' + basename(path) + '.' + randomUUID() + '.tmp');
  let handle;
  try {
    handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, mode);
    await handle.writeFile(value, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, path);
    await chmod(path, mode);
  } catch {
    try { await handle?.close(); } catch {}
    try { await unlink(temporary); } catch {}
    throw new Error('DII State Authority protected configuration could not be written.');
  }
}

/**
 * Fetch the existing Standard SSM parameters without printing their values.
 * Writes the token to an owner-only file and emits an environment file that
 * contains only the non-secret URL and token-file path.
 */
export async function loadDiiStateAuthoritySsmConfig({
  region = 'eu-north-1',
  secretDirectory = '/run/metadusk-dii/secrets',
  environmentFile = '/run/metadusk-dii/state-authority.env',
  getParameter,
  execFileImpl = execFileAsync,
} = {}) {
  if (typeof region !== 'string' || !/^[a-z]{2}-[a-z]+-[0-9]$/.test(region) ||
      !isAbsolute(secretDirectory) || !isAbsolute(environmentFile) ||
      typeof execFileImpl !== 'function') {
    throw new TypeError('DII State Authority SSM loader configuration is invalid.');
  }
  const getter = getParameter ?? (name => readSsmParameter(name, { region, execFileImpl }));
  let endpoint;
  let token;
  try {
    [endpoint, token] = await Promise.all([
      getter(DII_STATE_AUTHORITY_URL_PARAMETER),
      getter(DII_STATE_AUTHORITY_TOKEN_PARAMETER),
    ]);
  } catch {
    throw new Error('DII State Authority configuration could not be loaded.');
  }
  if (endpoint !== DII_STATE_AUTHORITY_EXPECTED_ORIGIN || !validToken(token)) {
    throw new Error('DII State Authority configuration does not match the dedicated production edge.');
  }
  await ensurePrivateDirectory(secretDirectory);
  const tokenFile = join(secretDirectory, 'state-authority-token');
  await atomicWrite(tokenFile, token, 0o400);
  const envDirectory = dirname(environmentFile);
  await ensurePrivateDirectory(envDirectory);
  await atomicWrite(environmentFile,
    'IDENTITY_DII_STATE_AUTHORITY_URL=' + endpoint + '\n' +
    'IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE=' + tokenFile + '\n',
    0o600);
  return Object.freeze({ endpoint, tokenFile, environmentFile });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const result = await loadDiiStateAuthoritySsmConfig();
    process.stdout.write('DII State Authority protected runtime configuration prepared.\n');
    process.stdout.write('Environment file: ' + result.environmentFile + '\n');
  } catch {
    process.stderr.write('DII State Authority protected runtime configuration failed.\n');
    process.exitCode = 1;
  }
}
