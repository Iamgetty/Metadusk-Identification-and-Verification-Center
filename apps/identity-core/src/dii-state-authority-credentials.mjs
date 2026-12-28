import { constants, fstatSync, openSync, readFileSync, closeSync, lstatSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';

export const DII_STATE_AUTHORITY_EXPECTED_ORIGIN = 'https://metadusk-dii-edge.metadusk.workers.dev';

export function assertDedicatedDiiStateAuthorityEndpoint(endpoint, env = process.env) {
  if (env.NODE_ENV === 'production' && endpoint !== DII_STATE_AUTHORITY_EXPECTED_ORIGIN) {
    throw new Error('Production DII State Authority must use the dedicated DII edge origin.');
  }
  return endpoint;
}

function validateToken(value) {
  if (typeof value !== 'string' || value.length < 32 || value.length > 4096 ||
      value.trim() !== value || value.includes(String.fromCharCode(10)) ||
      value.includes(String.fromCharCode(13)) || value.includes(String.fromCharCode(0))) {
    throw new Error('DII State Authority service token is invalid.');
  }
  return value;
}

/**
 * Load the internal State Authority token from a protected, owner-only file.
 * Environment injection is retained for non-production tests and local use.
 * The file descriptor uses O_NOFOLLOW so a symlink cannot redirect secret reads.
 */
export function loadDiiStateAuthorityToken(env = process.env) {
  const filePath = env.IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE;
  const environmentToken = env.IDENTITY_DII_STATE_AUTHORITY_TOKEN;
  if (filePath !== undefined && environmentToken !== undefined) {
    throw new Error('Configure only the DII State Authority token file, not both token sources.');
  }
  if (filePath !== undefined) {
    if (typeof filePath !== 'string' || filePath.length === 0 || !isAbsolute(filePath) ||
        !Number.isInteger(constants.O_NOFOLLOW)) {
      throw new Error('DII State Authority token file path is invalid.');
    }
    let descriptor;
    let buffer;
    try {
      const directoryStat = lstatSync(dirname(filePath));
      if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink() ||
          (directoryStat.mode & 0o077) !== 0 ||
          (typeof process.getuid === 'function' && directoryStat.uid !== process.getuid())) {
        throw new Error('DII State Authority token directory permissions are invalid.');
      }
      descriptor = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
      const stat = fstatSync(descriptor);
      if (!stat.isFile() || (stat.mode & 0o077) !== 0 ||
          (typeof process.getuid === 'function' && stat.uid !== process.getuid()) ||
          stat.size < 32 || stat.size > 4096) {
        throw new Error('DII State Authority token file permissions or size are invalid.');
      }
      buffer = readFileSync(descriptor);
      return validateToken(buffer.toString('utf8'));
    } catch {
      throw new Error('DII State Authority token file is unavailable or invalid.');
    } finally {
      buffer?.fill(0);
      if (descriptor !== undefined) closeSync(descriptor);
    }
  }
  if (env.NODE_ENV === 'production') {
    throw new Error('Production DII State Authority requires a protected token file.');
  }
  if (environmentToken === undefined) {
    throw new Error('IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE or IDENTITY_DII_STATE_AUTHORITY_TOKEN is required.');
  }
  return validateToken(environmentToken);
}
