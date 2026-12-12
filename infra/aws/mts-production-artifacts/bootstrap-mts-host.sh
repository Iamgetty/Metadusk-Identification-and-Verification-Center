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
  [[ "$(docker network inspect mts-production-origin --format '{{(index .IPAM.Config 0).Gateway}}')" == "172.21.0.1" ]]
else
  docker network create --driver bridge --subnet 172.21.0.0/16 --gateway 172.21.0.1 mts-production-origin >/dev/null
fi

# The production API requires a separate, networkless evidence-parser sidecar.
# Its only shared state is a 16 MiB memory-backed tmpfs Docker volume. Refuse
# any pre-existing volume that is not configured as tmpfs.
PARSER_VOLUME="mts-production-parser-ipc"
if docker volume inspect "$PARSER_VOLUME" >/dev/null 2>&1; then
  [[ "$(docker volume inspect "$PARSER_VOLUME" --format '{{.Options.type}}')" == "tmpfs" ]]
  [[ "$(docker volume inspect "$PARSER_VOLUME" --format '{{.Options.device}}')" == "tmpfs" ]]
  VOLUME_OPTIONS="$(docker volume inspect "$PARSER_VOLUME" --format '{{.Options.o}}')"
  [[ "$VOLUME_OPTIONS" == *"size=16m"* && "$VOLUME_OPTIONS" == *"uid=65532"* && "$VOLUME_OPTIONS" == *"gid=65532"* && "$VOLUME_OPTIONS" == *"mode=0700"* ]]
else
  docker volume create --driver local \
    --opt type=tmpfs \
    --opt device=tmpfs \
    --opt o=size=16m,uid=65532,gid=65532,mode=0700 \
    "$PARSER_VOLUME" >/dev/null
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
docker image inspect "$IMAGE" --format '{{json .Config.User}}' | grep -q '65532'

# Replace only the dedicated MTS containers. The parser has no network namespace,
# no host bind mounts, no capabilities and no durable storage.
docker rm -f mts-production-api mts-production-parser >/dev/null 2>&1 || true
docker run --detach \
  --name mts-production-parser \
  --restart unless-stopped \
  --entrypoint /nodejs/bin/node \
  --network none \
  --mount "type=volume,src=$PARSER_VOLUME,dst=/run/metadusk-evidence-parser" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --memory 512m \
  --memory-swap 512m \
  --cpus 1.0 \
  --pids-limit 32 \
  --ulimit nofile=64:64 \
  --ulimit core=0:0 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65532:65532 \
  --env METADUSK_PARSER_SOCKET=/run/metadusk-evidence-parser/parser.sock \
  --env METADUSK_PARSER_LAUNCHER=/app/evidence-parser-launcher \
  --health-cmd '/nodejs/bin/node -e "const fs=require(\\\"node:fs\\\");const p=\\\"/run/metadusk-evidence-parser/parser.sock\\\";try{const s=fs.lstatSync(p);process.exit(s.isSocket()&&s.uid===65532&&(s.mode&511)===384?0:1)}catch{process.exit(1)}"' \
  --health-interval 5s \
  --health-timeout 2s \
  --health-retries 12 \
  --health-start-period 5s \
  --log-driver none \
  "$IMAGE" dist/evidence-parser-supervisor.js

PARSER_READY=false
for attempt in $(seq 1 30); do
  PARSER_STATUS="$(docker inspect mts-production-parser --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' 2>/dev/null || true)"
  if [[ "$PARSER_STATUS" == "healthy" ]]; then
    PARSER_READY=true
    break
  fi
  PARSER_RUNNING="$(docker inspect mts-production-parser --format '{{.State.Running}}' 2>/dev/null || true)"
  [[ "$PARSER_RUNNING" == "true" ]] || break
  sleep 2
done
if [[ "$PARSER_READY" != "true" ]]; then
  docker rm -f mts-production-parser >/dev/null 2>&1 || true
  docker volume rm "$PARSER_VOLUME" >/dev/null 2>&1 || true
  echo "MTS isolated parser did not create its private AF_UNIX socket; API was not started." >&2
  exit 1
fi

# Bind the API inside the existing private bridge at the exact Cloudflare
# service-directory destination. No host port or inbound SG rule is opened.
docker run --detach \
  --name mts-production-api \
  --restart unless-stopped \
  --network mts-production-origin \
  --ip 172.21.0.5 \
  --mount "type=volume,src=$PARSER_VOLUME,dst=/run/metadusk-evidence-parser" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --memory 512m \
  --memory-swap 512m \
  --cpus 1.0 \
  --pids-limit 128 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65532:65532 \
  --env NODE_ENV=production \
  --env HOST=0.0.0.0 \
  --env PORT="$MTS_SERVICE_PORT" \
  --env METADUSK_PARSER_SOCKET=/run/metadusk-evidence-parser/parser.sock \
  --health-cmd '/nodejs/bin/node -e "fetch(\\"http://127.0.0.1:8080/health/ready\\").then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"' \
  --health-interval 10s \
  --health-timeout 3s \
  --health-retries 6 \
  --health-start-period 10s \
  --log-driver none \
  "$IMAGE"

for attempt in $(seq 1 30); do
  API_STATUS="$(docker inspect mts-production-api --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' 2>/dev/null || true)"
  if [[ "$API_STATUS" == "healthy" ]] && curl --fail --silent http://172.21.0.5:8080/health/ready >/dev/null 2>&1; then
    exit 0
  fi
  API_RUNNING="$(docker inspect mts-production-api --format '{{.State.Running}}' 2>/dev/null || true)"
  [[ "$API_RUNNING" == "true" ]] || break
  sleep 2
done

docker rm -f mts-production-api mts-production-parser >/dev/null 2>&1 || true
docker volume rm "$PARSER_VOLUME" >/dev/null 2>&1 || true
echo "MTS production API/parser readiness failed; both containers were removed." >&2
exit 1
