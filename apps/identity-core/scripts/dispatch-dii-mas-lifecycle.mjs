import { createDiiFirstPartyStateAuthorityRuntime } from '../src/dii-first-party-state-authority-runtime.mjs';
import { createDiiMasLifecycleOutboxDispatcher } from '../src/dii-mas-lifecycle-outbox-dispatcher.mjs';
import { createDiiMasLifecycleHttpProvider } from '../src/dii-mas-lifecycle-http-provider.mjs';
import { createDiiMasLifecycleTrustProvider } from '../deploy/providers/mas-dii-lifecycle-trust-provider.mjs';

function required(name, maximum = 256) {
  const value = process.env[name];
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new Error(name + ' is required.');
  return value;
}
function boundedInteger(name, minimum, maximum) {
  const value = required(name, 16);
  if (!/^(0|[1-9][0-9]*)$/.test(value)) throw new TypeError(name + ' must be an integer.');
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < minimum || number > maximum) {
    throw new TypeError(name + ' is outside its permitted range.');
  }
  return number;
}

async function main() {
  const tenantId = required('IDENTITY_DII_STATE_AUTHORITY_TENANT_ID', 128);
  const workerId = required('IDENTITY_MAS_LIFECYCLE_WORKER_ID', 128);
  const leaseSeconds = boundedInteger('IDENTITY_MAS_LIFECYCLE_LEASE_SECONDS', 10, 300);
  const batchLimit = boundedInteger('IDENTITY_MAS_LIFECYCLE_BATCH_LIMIT', 1, 25);
  const stateAuthorityRuntime = createDiiFirstPartyStateAuthorityRuntime();
  let trust;
  try {
    trust = await createDiiMasLifecycleTrustProvider();
    const masLifecycleProvider = createDiiMasLifecycleHttpProvider({
      endpoint: trust.endpoint,
      expectedAuthority: trust.expectedAuthority,
      expectedKeyId: trust.keyId,
      expectedClientFingerprintSha256: trust.clientCertificateFingerprintSha256,
      tlsOptions: trust.tlsOptions,
      signingKeyProvider: trust.signingKeyProvider,
    });
    const dispatcher = createDiiMasLifecycleOutboxDispatcher({
      stateAuthority: stateAuthorityRuntime.authority,
      masLifecycleProvider,
      workerId,
      leaseSeconds,
      batchLimit,
    });
    if (await dispatcher.healthCheck(tenantId) !== true) {
      throw new Error('DII State Authority or MAS lifecycle transport is not ready.');
    }
    const result = await dispatcher.dispatchOnce({ tenantId });
    process.stdout.write(JSON.stringify(result) + '\n');
    if (result.deferred > 0) process.exitCode = 1;
  } finally {
    if (typeof trust?.close === 'function') await trust.close();
  }
}

main().catch(() => {
  process.stderr.write('DII_MAS_LIFECYCLE_DISPATCH_FAILED\n');
  process.exitCode = 1;
});
