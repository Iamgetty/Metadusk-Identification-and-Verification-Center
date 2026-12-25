import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runnerSupportsDiiProfile } from './storage-mode-runner-applicability.mjs';
import { DII_IDENTITY_AUTHORITIES, DII_STORAGE_MODES } from './storage-mode-conformance.mjs';

const SCRIPT_BY_RUNNER = Object.freeze({
  'identity-provider': 'run-customer-identity-provider-conformance.mjs',
  'audit-history': 'run-customer-audit-history-conformance.mjs',
  'privacy-export': 'run-customer-privacy-export-conformance.mjs',
  'privacy-deletion': 'run-customer-privacy-deletion-conformance.mjs',
  'account-security': 'run-customer-account-security-conformance.mjs',
  metadata: 'run-customer-metadata-conformance.mjs',
  'rate-limiter': 'run-account-security-rate-limiter-conformance.mjs',
  signing: 'run-signing-key-conformance.mjs',
  'oidc-provider': 'run-oidc-postgres-synthetic-conformance.mjs',
  webauthn: 'run-customer-webauthn-conformance.mjs',
  'delegated-registration-lifecycle': '../conformance/run-customer-identity-registration-lifecycle-conformance.mjs',
  'portable-identity': 'run-portable-identity-authority-conformance.mjs',
});

const CELL_ENV_KEYS = new Set([
  'NODE_ENV',
  'IDENTITY_CONFORMANCE_TENANT_ID',
  'IDENTITY_CUSTOMER_TENANT_ID',
  'IDENTITY_CONFORMANCE_PROVIDER_MODULE',
  'IDENTITY_DELEGATED_CONFORMANCE_HARNESS_MODULE',
  'IDENTITY_DELEGATED_CONFORMANCE_HARNESS_CONFIG_FILE',
  'IDENTITY_CONFORMANCE_CREDENTIALS_FILE',
  'IDENTITY_CONFORMANCE_EXPECTED_SUBJECT',
  'IDENTITY_AUDIT_HISTORY_CONFORMANCE_MODULE',
  'IDENTITY_PRIVACY_EXPORT_CONFORMANCE_MODULE',
  'IDENTITY_PRIVACY_DELETION_CONFORMANCE_MODULE',
  'IDENTITY_ACCOUNT_SECURITY_CONFORMANCE_MODULE',
  'IDENTITY_CUSTOMER_METADATA_STORE_MODULE',
  'IDENTITY_CONFORMANCE_TEST_IDENTITY_ID',
  'IDENTITY_CONFORMANCE_TEST_CLIENT_ID',
  'IDENTITY_CONFORMANCE_RATE_LIMITER_MODULE',
  'IDENTITY_CONFORMANCE_RATE_LIMIT_SUBJECT',
  'IDENTITY_SIGNING_KEY_PROVIDER_MODULE',
  'IDENTITY_CONFORMANCE_SIGNING_KEY_NAMESPACE',
  'IDENTITY_OIDC_ISSUER',
  'IDENTITY_OIDC_CLIENT_ID',
  'IDENTITY_OIDC_CLIENT_SECRET',
  'IDENTITY_OIDC_SESSION_ENCRYPTION_KEY',
  'IDENTITY_OIDC_SCOPES',
  'IDENTITY_OIDC_CONFORMANCE_APPROVED',
  'IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT',
  'IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT',
  'IDENTITY_OIDC_REDIRECT_URI',
  'IDENTITY_WEBAUTHN_CONFORMANCE_MODULE',
  'IDENTITY_PORTABLE_CONFORMANCE_FIXTURES_MODULE',
  'IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_URL',
  'IDENTITY_PORTABLE_CREDENTIAL_AUTHORITY_TOKEN',
  'IDENTITY_PORTABLE_AUDIT_WITNESS_URL',
  'IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN',
  'IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON',
  'IDENTITY_PORTABLE_CREDENTIAL_ISSUER',
  'IDENTITY_PORTABLE_CREDENTIAL_AUDIENCE',
  'IDENTITY_PORTABLE_CREDENTIAL_ORIGIN',
  'IDENTITY_PORTABLE_CREDENTIAL_RP_ID',
  'IDENTITY_CONFORMANCE_WEBAUTHN_SUBJECT',
  'IDENTITY_MIS_API_URL',
  'IDENTITY_MIS_API_TOKEN',
  'TRADEMATE_IDENTITY_DATABASE_URL',
  'TRADEMATE_IDENTITY_PGSSLROOTCERT',
  'TRADEMATE_IDENTITY_PGSSL_SERVERNAME',
  'TRADEMATE_IDENTITY_PGSSLMODE',
]);

const AUTHORIZATION_FLAGS = new Set([
  'DII_CONFORMANCE_EXECUTION_APPROVED',
  'IDENTITY_ALLOW_CONFORMANCE_WRITES',
  'IDENTITY_ALLOW_ACCOUNT_SECURITY_CONFORMANCE_WRITES',
  'IDENTITY_ALLOW_WEBAUTHN_CONFORMANCE_WRITES',
  'IDENTITY_ALLOW_CONFORMANCE_RATE_LIMIT_WRITES',
  'IDENTITY_ALLOW_CONFORMANCE_SIGNING',
  'IDENTITY_ALLOW_CONFORMANCE_ROTATION',
]);

export const DII_PROCESS_RUNNER_ENVELOPE_VERSION = '1.0.0';

const MAX_OUTPUT_BYTES = 1024 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function lastJsonObject(source) {
  let last = null;
  let start = -1, depth = 0, inString = false, escaped = false;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (start < 0) {
      if (ch === '{') { start = i; depth = 1; }
      continue;
    }
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        try { last = JSON.parse(source.slice(start, i + 1)); } catch {}
        start = -1;
      }
    }
  }
  return last;
}

function validateCellConfig(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('A per-cell runner environment map is required.');
  }
  const result = {};
  for (const [key, item] of Object.entries(value)) {
    if (!CELL_ENV_KEYS.has(key) || AUTHORIZATION_FLAGS.has(key) ||
        typeof item !== 'string' || item.length > 8192 || item.includes(String.fromCharCode(0))) {
      throw new TypeError('Per-cell runner configuration contains an unsupported environment setting.');
    }
    result[key] = item;
  }
  return Object.freeze(result);
}

/**
 * Creates process-backed runner functions. Each function launches the actual
 * repository conformance CLI in a fresh Node process and parses only its
 * redacted JSON report. Authorization flags are inherited, never enabled here.
 */
export function createDiiProcessBackedRunners({
  cellEnvironment,
  cwd = resolve(fileURLToPath(new URL('..', import.meta.url))),
  timeoutMs = 15 * 60 * 1000,
  nodePath = process.execPath,
} = {}) {
  if (!cellEnvironment || typeof cellEnvironment !== 'object' || Array.isArray(cellEnvironment)) {
    throw new TypeError('Per-cell runner environment configuration is required.');
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 30 * 60 * 1000) {
    throw new TypeError('Runner timeout must be between one second and thirty minutes.');
  }

  const runners = {};
  for (const [runnerId, script] of Object.entries(SCRIPT_BY_RUNNER)) {
    runners[runnerId] = async ({ storageMode, identityAuthority, cellRunId }) => {
      if (!DII_STORAGE_MODES.includes(storageMode) ||
          !DII_IDENTITY_AUTHORITIES.includes(identityAuthority) ||
          typeof cellRunId !== 'string' || !UUID.test(cellRunId)) {
        throw new TypeError('A supported DII profile and valid cell run ID are required.');
      }
      if (!runnerSupportsDiiProfile(runnerId, storageMode, identityAuthority)) {
        throw new TypeError('Conformance runner is not supported for the selected DII profile.');
      }
      const key = storageMode + '.' + identityAuthority;
      const configured = validateCellConfig(cellEnvironment[key] ?? {});
      const nodeEnv = configured.NODE_ENV ?? process.env.NODE_ENV;
      if (!['staging', 'test'].includes(nodeEnv)) {
        throw new Error('Conformance runner environment is not staging or test.');
      }
      const tenantId = configured.IDENTITY_CONFORMANCE_TENANT_ID;
      if (typeof tenantId !== 'string' ||
          !/^mdi-conformance-[a-z0-9][a-z0-9-]{0,80}$/.test(tenantId)) {
        throw new Error('Each cell requires a reserved synthetic conformance tenant.');
      }
      // Do not pass the parent process environment wholesale: it may contain
      // unrelated cloud, deployment or production credentials. Preserve only
      // the small set of OS/runtime variables required to launch Node, and the
      // explicit operator authorization flags. Provider credentials and
      // endpoints must be supplied in this cell's protected environment file.
      const inheritedRuntimeEnv = {};
      for (const name of [
        'PATH', 'Path', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
        'HOME', 'USERPROFILE', 'CI',
      ]) {
        if (typeof process.env[name] === 'string') inheritedRuntimeEnv[name] = process.env[name];
      }
      for (const name of AUTHORIZATION_FLAGS) {
        if (process.env[name] === 'true') inheritedRuntimeEnv[name] = 'true';
      }
      const isolatedConfig = runnerId === 'delegated-registration-lifecycle'
        ? Object.fromEntries([
            'NODE_ENV',
            'IDENTITY_CONFORMANCE_TENANT_ID',
            'IDENTITY_DELEGATED_CONFORMANCE_HARNESS_MODULE',
            'IDENTITY_DELEGATED_CONFORMANCE_HARNESS_CONFIG_FILE',
          ].filter(name => typeof configured[name] === 'string').map(name => [name, configured[name]]))
        : configured;
      const env = {
        ...inheritedRuntimeEnv,
        ...isolatedConfig,
        NODE_ENV: nodeEnv,
        IDENTITY_CONFORMANCE_TENANT_ID: tenantId,
        IDENTITY_CUSTOMER_TENANT_ID: configured.IDENTITY_CUSTOMER_TENANT_ID ?? tenantId,
        DII_CONFORMANCE_STORAGE_MODE: storageMode,
        DII_CONFORMANCE_IDENTITY_AUTHORITY: identityAuthority,
        DII_CONFORMANCE_CELL_RUN_ID: cellRunId,
      };
      const child = spawn(nodePath, [resolve(cwd, 'scripts', script)], {
        cwd,
        env,
        stdio: ['ignore', 'pipe', 'ignore'],
        windowsHide: true,
      });
      let stdout = '';
      let outputBytes = 0;
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);
      try {
        child.stdout.on('data', chunk => {
          outputBytes += chunk.length;
          if (outputBytes > MAX_OUTPUT_BYTES) {
            child.kill('SIGKILL');
            return;
          }
          stdout += chunk.toString('utf8');
        });
        const exitCode = await new Promise((resolveExit, reject) => {
          child.once('error', () => reject(new Error('Conformance runner process failed to start.')));
          child.once('close', code => resolveExit(code));
        });
        if (timedOut) throw new Error('Conformance runner timed out.');
        if (outputBytes > MAX_OUTPUT_BYTES) throw new Error('Conformance runner output exceeded its permitted size.');
        const report = lastJsonObject(stdout);
        if (exitCode !== 0 || !report || typeof report !== 'object' ||
            typeof report.runId !== 'string' || !UUID.test(report.runId) ||
            typeof report.passed !== 'boolean' || !Array.isArray(report.checks)) {
          throw new Error('Conformance runner did not emit a valid passing or failing report.');
        }
        return Object.freeze({
          runnerContractVersion: DII_PROCESS_RUNNER_ENVELOPE_VERSION,
          runnerId,
          storageMode,
          identityAuthority,
          cellRunId,
          runId: report.runId,
          passed: report.passed,
          checks: Object.freeze(report.checks.map(check =>
            check && typeof check === 'object' && !Array.isArray(check)
              ? Object.freeze({ id: check.id, passed: check.passed })
              : check,
          )),
        });
      } finally {
        clearTimeout(timer);
        stdout = '';
      }
    };
  }
  return Object.freeze(runners);
}
