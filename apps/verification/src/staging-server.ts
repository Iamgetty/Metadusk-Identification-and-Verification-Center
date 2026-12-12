import { fileURLToPath } from 'node:url';
import { createVerificationServer, loadConfiguredVerificationRuntime } from './server.js';
import { createMtsShutdown } from './shutdown.js';

/**
 * Explicit non-production entrypoint. Unlike server.ts, this path never forces
 * NODE_ENV=production, and it requires a deliberate staging approval flag.
 */
export function assertStagingLaunchPolicy(env: NodeJS.ProcessEnv = process.env): void {
  if (env.NODE_ENV !== 'staging') {
    throw new Error('The MTS staging entrypoint requires NODE_ENV=staging.');
  }
  if (env.METADUSK_VERIFICATION_STAGING_APPROVED !== 'true') {
    throw new Error('MTS staging execution requires METADUSK_VERIFICATION_STAGING_APPROVED=true.');
  }
  if ((env.SMILE_ID_ENVIRONMENT ?? 'sandbox') !== 'sandbox') {
    throw new Error('The MTS staging entrypoint accepts sandbox Smile ID credentials only.');
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  assertStagingLaunchPolicy(process.env);
  const { runtime, callbackRelay, callbackKey, verificationIdKey } = loadConfiguredVerificationRuntime(process.env);
  if (!runtime) {
    throw new Error('MTS staging requires explicit OIDC issuer and country coverage configuration.');
  }
  const port = Number.parseInt(process.env.PORT ?? '8080', 10);
  const host = process.env.HOST ?? '0.0.0.0';
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535.');
  }
  const shutdownController = new AbortController();
  const server = createVerificationServer(runtime, callbackRelay, verificationIdKey, shutdownController.signal);
  server.listen(port, host, () => process.stdout.write(`Metadusk Trust Services staging API listening on ${host}:${port}\\n`));
  const shutdown = createMtsShutdown(server, [callbackKey, verificationIdKey], (code) => process.exit(code), shutdownController, 5_000);
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
