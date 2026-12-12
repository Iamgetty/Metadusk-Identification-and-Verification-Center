#!/usr/bin/env bash
# Run only on the dedicated MTS production EC2 host through SSM.
# The AMI must be prebuilt with Docker, AWS CLI v2, cosign and sha256sum.
set -Eeuo pipefail
umask 077

: "${MTS_ARTIFACT_BUCKET:?MTS_ARTIFACT_BUCKET is required}"
: "${MTS_BUNDLE_SHA256:?MTS_BUNDLE_SHA256 is required}"
: "${MTS_ATTESTATION_BUNDLE:?MTS_ATTESTATION_BUNDLE is required}"
: "${MTS_SOURCE_REPOSITORY:=Iamgetty/metadusk-identity}"
: "${MTS_SOURCE_REF:=refs/heads/main}"
: "${MTS_SERVICE_PORT:=8080}"

[[ "$MTS_ARTIFACT_BUCKET" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]]
[[ "$MTS_BUNDLE_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$MTS_SERVICE_PORT" == "8080" ]]
command -v docker >/dev/null
command -v aws >/dev/null
command -v cosign >/dev/null
command -v sha256sum >/dev/null

WORKDIR="$(mktemp -d /var/tmp/mts-release.XXXXXX)"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

KEY="releases/sha256/$MTS_BUNDLE_SHA256"
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/mts-image.tar.gz" "$WORKDIR/mts-image.tar.gz" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/mts-image.tar.gz.sha256" "$WORKDIR/mts-image.tar.gz.sha256" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/attestation.bundle.json" "$WORKDIR/attestation.bundle.json" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/release.txt" "$WORKDIR/release.txt" >/dev/null

EXPECTED="$(tr -d '[:space:]' < "$WORKDIR/mts-image.tar.gz.sha256")"
[[ "$EXPECTED" == "$MTS_BUNDLE_SHA256" ]]
printf '%s  %s\n' "$EXPECTED" "$WORKDIR/mts-image.tar.gz" | sha256sum --check --status

# Require a GitHub Actions provenance attestation for this exact bundle digest.
# The bundle is verified locally; no GitHub API access or general internet egress.
cosign verify-blob-attestation \
  --bundle "$WORKDIR/attestation.bundle.json" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github.com/$MTS_SOURCE_REPOSITORY/.github/workflows/.*@refs/heads/main$" \
  --type "https://slsa.dev/provenance/v1" \
  "$WORKDIR/mts-image.tar.gz" >/dev/null

grep -Fqx "source_commit=$(awk -F= '$1=="source_commit"{print $2}' "$WORKDIR/release.txt")" "$WORKDIR/release.txt"
SOURCE_COMMIT="$(awk -F= '$1=="source_commit"{print $2}' "$WORKDIR/release.txt")"
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]]
grep -Fqx "bundle_sha256=$MTS_BUNDLE_SHA256" "$WORKDIR/release.txt"

# Load only after digest and provenance checks have both succeeded.
docker load --input "$WORKDIR/mts-image.tar.gz"
IMAGE="metadusk-verification:$SOURCE_COMMIT"
docker image inspect "$IMAGE" >/dev/null
docker image inspect "$IMAGE" --format '{{json .Config.Env}}' | grep -q '"NODE_ENV=production"'
docker image inspect "$IMAGE" --format '{{json .Config.Cmd}}' | grep -q '"dist/server.js"'

# Health/metadata-only operation. Do not publish the port; cloudflared reaches
# this loopback service from the same host/network namespace only.
docker rm -f mts-production-api >/dev/null 2>&1 || true
docker run --detach \
  --name mts-production-api \
  --restart unless-stopped \
  --network host \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --memory 512m \
  --cpus 1.0 \
  --pids-limit 128 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65532:65532 \
  --env NODE_ENV=production \
  --env HOST=127.0.0.1 \
  --env PORT="$MTS_SERVICE_PORT" \
  --env METADUSK_VERIFICATION_EXECUTION_ENABLED=false \
  "$IMAGE"

for attempt in $(seq 1 30); do
  if curl --fail --silent --show-error http://127.0.0.1:8080/health/ready >/dev/null 2>&1; then
    exit 0
  fi
  sleep 2
done

docker logs --tail 100 mts-production-api >&2 || true
docker rm -f mts-production-api >/dev/null 2>&1 || true
echo "MTS production health check failed; container removed." >&2
exit 1
