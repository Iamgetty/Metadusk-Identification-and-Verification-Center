import { createDiiMasLifecycleTrustProvider } from '../deploy/providers/mas-dii-lifecycle-trust-provider.mjs';

async function main() {
  let trust;
  try {
    trust = await createDiiMasLifecycleTrustProvider();
    process.stdout.write(JSON.stringify({
      requestKeyId: trust.keyId,
      requestPublicKeyPem: trust.requestPublicKeyPem,
      clientCertificateFingerprintSha256: trust.clientCertificateFingerprintSha256,
      authority: trust.expectedAuthority,
      endpoint: trust.endpoint,
    }, null, 2) + '\n');
  } finally {
    if (typeof trust?.close === 'function') await trust.close();
  }
}

main().catch(() => {
  process.stderr.write('DII_MAS_LIFECYCLE_TRUST_EXPORT_FAILED\n');
  process.exitCode = 1;
});
