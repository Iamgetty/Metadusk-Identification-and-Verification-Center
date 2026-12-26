import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiSigningWorker } from '../cloudflare/dii-signing-worker.mjs';

test('dedicated DII signer logs only the fixed event, endpoint label and allowlisted diagnostic', async () => {
  const auth = ['synthetic', 'qualification', 'fixture', 'value', '123456789'].join('-');
  const kmsAuth = ['synthetic', 'kms', 'authorization', 'fixture', 'value', '12345678901234567890'].join('-');
  const privateUrl = 'https://private.example/internal/signing/v1/health?token=synthetic-secret';
  const privateMessage = `request failed for ${privateUrl}; person@example.com`;
  const entries = [];
  const originalWarn = console.warn;
  console.warn = (...args) => entries.push(args);

  try {
    const worker = createDiiSigningWorker({
      fetchImpl: async () => {
        throw new TypeError(privateMessage);
      },
    });
    const response = await worker.fetch(new Request(
      'https://dii-signer.example/internal/signing/v1/health',
      { headers: { 'x-dii-qualification-authorization': auth } },
    ), {
      DII_QUALIFICATION_SHARED_SECRET: auth,
      DII_KMS_SIGNER_AUTHORIZATION: kmsAuth,
      DII_KMS_SIGNER_URL: 'https://xia3xt1i1j.execute-api.eu-north-1.amazonaws.com/prod',
    });

    assert.equal(response.status, 503);
  } finally {
    console.warn = originalWarn;
  }

  assert.equal(entries.length, 1);
  assert.equal(entries[0][0], 'dii_kms_upstream_failure');
  assert.deepEqual(entries[0][1], {
    endpoint: 'health',
    diagnostic: 'kms_health_transport_network_error',
  });
  const serialized = JSON.stringify(entries);
  for (const sensitive of [
    privateUrl,
    'synthetic-secret',
    'person@example.com',
    'synthetic-qualification-secret',
    'synthetic-kms-authorization-secret',
    'request failed',
  ]) {
    assert.equal(serialized.includes(sensitive), false, `unexpected telemetry value: ${sensitive}`);
  }
});
