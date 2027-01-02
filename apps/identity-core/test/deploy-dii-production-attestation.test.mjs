import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const script = await readFile(
  resolve(import.meta.dirname, '../deploy/scripts/deploy-dii-production.sh'),
  'utf8',
);

test('DII deployment requires an immutable image digest and exact source commit', () => {
  assert.match(script, /DII_SOURCE_COMMIT/);
  assert.match(script, /\^\[a-f0-9\]\{40\}\$/);
  assert.match(script, /metadusk\/dii-production@sha256:/);
  assert.match(script, /DII_IMAGE must be an immutable digest/);
  assert.ok(script.includes(String.raw`dkr-ecr\.`));
  assert.match(script, /AWS_USE_DUALSTACK_ENDPOINT=true/);
});

test('DII deployment verifies signed provenance for the exact ECR manifest and source before pulling', () => {
  const verify = script.indexOf('gh attestation verify "$IMAGE_MANIFEST"');
  const pull = script.indexOf('docker pull "$IMAGE"');
  assert.ok(verify >= 0, 'GitHub attestation verification must be mandatory');
  assert.ok(pull > verify, 'the image must not be pulled before provenance verification');
  assert.match(script, /--signer-workflow "\$WORKFLOW"/);
  assert.match(script, /--source-ref refs\/heads\/main/);
  assert.match(script, /--source-digest "\$SOURCE_COMMIT"/);
  assert.match(script, /--bundle "\$PROVENANCE_BUNDLE"/);
  assert.match(script, /--custom-trusted-root "\$TRUSTED_ROOT"/);
  assert.match(script, /image-manifest\.json/);
  assert.match(script, /imageManifest/);
  assert.match(script, /image_uri/);
});

test('DII deployment verifies an SPDX SBOM attestation for the same immutable ECR manifest', () => {
  const provenance = script.indexOf('gh attestation verify "$IMAGE_MANIFEST"');
  const sbom = script.indexOf('--predicate-type https://spdx.dev/Document/v2.3');
  const pull = script.indexOf('docker pull "$IMAGE"');
  assert.ok(sbom > provenance && sbom < pull);
  assert.match(script, /--bundle "\$SBOM_BUNDLE"/);
  assert.match(script, /--custom-trusted-root "\$TRUSTED_ROOT"/);
  assert.match(script, /SBOM attestation verification failed/);
});

test('DII deployment remains dry-run by default and requires explicit apply approval', () => {
  assert.match(script, /MODE="\$\{1:---check\}"/);
  assert.ok(script.includes('"$MODE" == "--apply"'));
  assert.match(script, /DII_PRODUCTION_DEPLOY_APPROVED=true/);
  assert.match(script, /CHECK ONLY: no image pull, container change, or service restart was performed/);
});
