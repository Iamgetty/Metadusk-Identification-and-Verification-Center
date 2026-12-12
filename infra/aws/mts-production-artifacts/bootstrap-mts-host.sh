#!/usr/bin/env bash
# Run only on the dedicated MTS production EC2 host through SSM.
# The immutable AMI must include Docker, AWS CLI v2, GitHub CLI and curl.
set -Eeuo pipefail
umask 077

: "${MTS_ARTIFACT_BUCKET:?MTS_ARTIFACT_BUCKET is required}"
: "${MTS_BUNDLE_SHA256:?MTS_BUNDLE_SHA256 is required}"
: "${MTS_SOURCE_REPOSITORY:=Iamgetty/metadusk-identity}"
: "${MTS_SOURCE_REF:=refs/heads/main}"
: "${MTS_SERVICE_PORT:=8080}"

[[ "$MTS_ARTIFACT_BUCKET" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]]
[[ "$MTS_BUNDLE_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$MTS_SERVICE_PORT" == "8080" ]]
command -v docker >/dev/null
command -v aws >/dev/null
command -v gh >/dev/null
command -v sha256sum >/dev/null
command -v curl >/dev/null

# Preserve the existing Cloudflare VPC service-directory origin address so the
# connector can be moved without changing the shared gateway mapping.
if docker network inspect mts-production-origin >/dev/null 2>&1; then
  [[ "$(docker network inspect mts-production-origin --format '{{(index .IPAM.Config 0).Subnet}}')" == "172.21.0.0/16" ]]
else
  docker network create --driver bridge --subnet 172.21.0.0/16 --gateway 172.21.0.1 mts-production-origin >/dev/null
fi

WORKDIR="$(mktemp -d /var/tmp/mts-release.XXXXXX)"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

KEY="releases/sha256/$MTS_BUNDLE_SHA256"
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/mts-image.tar.gz" "$WORKDIR/mts-image.tar.gz" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/mts-image.tar.gz.sha256" "$WORKDIR/mts-image.tar.gz.sha256" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/attestation.bundle.jsonl" "$WORKDIR/attestation.bundle.jsonl" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/trusted_root.jsonl" "$WORKDIR/trusted_root.jsonl" >/dev/null
aws s3api get-object --bucket "$MTS_ARTIFACT_BUCKET" --key "$KEY/release.txt" "$WORKDIR/release.txt" >/dev/null

EXPECTED="$(tr -d '[:space:]' < "$WORKDIR/mts-image.tar.gz.sha256")"
[[ "$EXPECTED" == "$MTS_BUNDLE_SHA256" ]]
printf '%s  %s\n' "$EXPECTED" "$WORKDIR/mts-image.tar.gz" | sha256sum --check --status

# Verify the downloaded DSSE bundle and Sigstore trust root entirely offline.
# Supplying both local files prevents GitHub API/TUF access from the production host.
GH_NO_UPDATE_NOTIFIER=1 gh attestation verify "$WORKDIR/mts-image.tar.gz" \
  --bundle "$WORKDIR/attestation.bundle.jsonl" \
  --custom-trusted-root "$WORKDIR/trusted_root.jsonl" \
  --repo "$MTS_SOURCE_REPOSITORY" \
  --source-ref "$MTS_SOURCE_REF" \
  --signer-workflow "$MTS_SOURCE_REPOSITORY/.github/workflows/mts-production-artifact-release.yml" >/dev/null

SOURCE_COMMIT="$(awk -F= '$1=="source_commit"{print $2}' "$WORKDIR/release.txt")"
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]]
grep -Fqx "bundle_sha256=$MTS_BUNDLE_SHA256" "$WORKDIR/release.txt"
grep -Fqx "image_tag=metadusk-verification:$SOURCE_COMMIT" "$WORKDIR/release.txt"

# Load only after digest and provenance checks have both succeeded.
docker load --input "$WORKDIR/mts-image.tar.gz"
IMAGE="metadusk-verification:$SOURCE_COMMIT"
docker image inspect "$IMAGE" >/dev/null
docker image inspect "$IMAGE" --format '{{json .Config.Env}}' | grep -q '"NODE_ENV=production"'
docker image inspect "$IMAGE" --format '{{json .Config.Cmd}}' | grep -q '"dist/server.js"'

# Bind the API inside a private Docker bridge at the exact IP already used by
# Cloudflare's VPC service directory. No host port or inbound SG rule is opened.
docker rm -f mts-production-api >/dev/null 2>&1 || true
docker run --detach \
  --name mts-production-api \
  --restart unless-stopped \
  --network mts-production-origin \
  --ip 172.21.0.5 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --memory 512m \
  --cpus 1.0 \
  --pids-limit 128 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65532:65532 \
  --env NODE_ENV=production \
  --env HOST=0.0.0.0 \
  --env PORT="$MTS_SERVICE_PORT" \
  "$IMAGE"

for attempt in $(seq 1 30); do
  if curl --fail --silent http://172.21.0.5:8080/health/ready >/dev/null 2>&1; then
    exit 0
  fi
  sleep 2
done

docker logs --tail 100 mts-production-api >&2 || true
docker rm -f mts-production-api >/dev/null 2>&1 || true
echo "MTS production health check failed; container removed." >&2
exit 1
