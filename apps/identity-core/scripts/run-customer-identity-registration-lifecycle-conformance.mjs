import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync, lstatSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { clearSensitiveValues } from '../src/clear-sensitive-values.mjs';
import { runDelegatedRegistrationLifecycleConformance } from '../src/delegated-registration-lifecycle-conformance.mjs';

function readHarnessConfig(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.length > 4096 || path.includes(String.fromCharCode(0))) {
    throw new Error('An absolute protected synthetic harness configuration file is required.');
  }
  let fd;
  let bytes;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!stat.isFile() || stat.size < 2 || stat.size > 64 * 1024 ||
        ![0o400, 0o600].includes(stat.mode & 0o777) ||
        (uid !== undefined && stat.uid !== uid)) {
      throw new Error('Harness configuration file permissions or metadata are invalid.');
    }
    bytes = readFileSync(fd);
    const config = JSON.parse(bytes.toString('utf8'));
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new Error('Harness configuration must contain a JSON object.');
    }
    return config;
  } finally {
    bytes?.fill(0);
    if (fd !== undefined) closeSync(fd);
  }
}

async function main() {
  if (!['staging', 'test'].includes(process.env.NODE_ENV) ||
      process.env.DII_CONFORMANCE_EXECUTION_APPROVED !== 'true' ||
      process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES !== 'true') {
    throw new Error('Positive delegated conformance requires explicit staging/test and synthetic-write approval.');
  }
  const modulePath = process.env.IDENTITY_DELEGATED_CONFORMANCE_HARNESS_MODULE;
  const configPath = process.env.IDENTITY_DELEGATED_CONFORMANCE_HARNESS_CONFIG_FILE;
  const tenantId = process.env.IDENTITY_CONFORMANCE_TENANT_ID;
  if (typeof modulePath !== 'string' || !isAbsolute(modulePath) ||
      typeof tenantId !== 'string' ||
      !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId)) {
    throw new Error('An absolute isolated harness module and reserved synthetic tenant are required.');
  }

  let harness;
  let config;
  try {
    const moduleStat = lstatSync(modulePath);
    const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!moduleStat.isFile() || moduleStat.isSymbolicLink() ||
        (uid !== undefined && moduleStat.uid !== uid) || (moduleStat.mode & 0o022) !== 0) {
      throw new Error('Harness module file ownership or metadata is invalid.');
    }
    config = readHarnessConfig(configPath);
    const loaded = await import(pathToFileURL(resolve(modulePath)).href);
    const factory = loaded.createDiiDelegatedAuthorityConformanceHarness;
    if (typeof factory !== 'function') {
      throw new Error('Harness module must export createDiiDelegatedAuthorityConformanceHarness().');
    }
    harness = await factory({ tenantId, config });
    const report = await runDelegatedRegistrationLifecycleConformance({
      provider: harness?.provider,
      harness,
      tenantId,
    });
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!report.passed) process.exitCode = 1;
  } finally {
    if (typeof harness?.close === 'function') {
      try { await harness.close(); } catch { process.exitCode = 1; }
    }
    clearSensitiveValues(config);
  }
}

main().catch(error => {
  const code = typeof error?.code === 'string' && /^[A-Z0-9_]+$/.test(error.code)
    ? error.code
    : 'UNCLASSIFIED';
  process.stderr.write('Positive delegated registration/lifecycle conformance failed closed (code=' + code + ').\\n');
  process.exitCode = 1;
});
