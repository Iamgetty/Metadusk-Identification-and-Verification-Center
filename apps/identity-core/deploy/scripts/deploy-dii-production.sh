#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Fail-closed deployment helper for the dedicated DII host.
# Dry-run is the default. A real deployment requires both --apply and an
# independently supplied DII_PRODUCTION_DEPLOY_APPROVED=true.

ROOT="${DII_RELEASE_DIR:-/opt/metadusk-dii/release/apps/identity-core}"
CONFIG_DIR="/etc/metadusk-dii"
IMAGE_ENV="$CONFIG_DIR/image.env"
IDENTITY_ENV="$CONFIG_DIR/identity.env"
COMPOSE="$ROOT/deploy/docker-compose.production.yml"
REGION="${AWS_REGION:-eu-north-1}"
APPROVAL="${DII_PRODUCTION_DEPLOY_APPROVED:-false}"

usage() { echo "Usage: $0 [--check|--apply]"; }
MODE="--check"
if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
if [[ $# -eq 1 ]]; then MODE="$1"; fi
[[ "$MODE" == "--check" || "$MODE" == "--apply" ]] || { usage >&2; exit 2; }

die() { echo "DII deployment: $*" >&2; exit 1; }
for file in "$IMAGE_ENV" "$IDENTITY_ENV" "$COMPOSE"; do
  [[ -f "$file" ]] || die "required file is missing: $file"
done
[[ "$(stat -c '%U:%a' "$IDENTITY_ENV")" == "root:600" || "$(stat -c '%U:%a' "$IDENTITY_ENV")" == "root:640" ]] || die "identity.env must be root-owned with mode 0600 or 0640"
[[ "$(stat -c '%U' "$IMAGE_ENV")" == "root" ]] || die "image.env must be root-owned"

mapfile -t image_lines < <(grep -E '^DII_IMAGE=' "$IMAGE_ENV" || true)
[[ ${#image_lines[@]} -eq 1 ]] || die "image.env must contain exactly one DII_IMAGE entry"
IMAGE="${image_lines[0]#DII_IMAGE=}"
REGEX="^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/metadusk/dii-production@sha256:[a-f0-9]{64}$"
[[ "$IMAGE" =~ $REGEX ]] || die "DII_IMAGE must be an immutable digest in the dedicated DII ECR repository"

grep -qx 'IDENTITY_PRODUCTION_RELEASE_APPROVED=true' "$IDENTITY_ENV" || die "identity.env must explicitly approve the release"
RELEASE_ID="$(sed -n 's/^IDENTITY_PRODUCTION_RELEASE_ID=//p' "$IDENTITY_ENV" | head -n1)"
[[ "$RELEASE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$ ]] || die "identity.env has no valid production release ID"

command -v docker >/dev/null || die "docker is unavailable"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"
command -v aws >/dev/null || die "AWS CLI is unavailable"
command -v curl >/dev/null || die "curl is unavailable"

echo "DII release candidate validated: $RELEASE_ID"
echo "Image: ${IMAGE%@sha256:*}@sha256:${IMAGE##*@sha256:}"
echo "Region: $REGION"
if [[ "$MODE" == "--check" ]]; then
  echo "CHECK ONLY: no image pull, container change, or service restart was performed."
  exit 0
fi
[[ "$APPROVAL" == "true" ]] || die "apply requires DII_PRODUCTION_DEPLOY_APPROVED=true in the invoking environment"

OLD_IMAGE="$IMAGE"
if docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" ps --status running --quiet identity | grep -q .; then
  OLD_IMAGE="$(docker inspect --format '{{.Config.Image}}' metadusk-dii-production 2>/dev/null || true)"
fi
[[ "$OLD_IMAGE" =~ $REGEX ]] || OLD_IMAGE=""

rollback() {
  status=$?
  trap - ERR
  if [[ $status -ne 0 && -n "$OLD_IMAGE" && "$OLD_IMAGE" != "$IMAGE" ]]; then
    echo "Deployment failed; restoring the previous immutable image." >&2
    tmp="$(mktemp "$IMAGE_ENV.XXXXXX")"
    sed "s|^DII_IMAGE=.*$|DII_IMAGE=$OLD_IMAGE|" "$IMAGE_ENV" > "$tmp"
    chown root:root "$tmp"
    chmod 0600 "$tmp"
    mv "$tmp" "$IMAGE_ENV"
    docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" up -d identity || true
  fi
  exit "$status"
}
trap rollback ERR

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "${IMAGE%%/*}"
docker pull "$IMAGE"
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" run --rm --no-deps --entrypoint node identity scripts/self-hosted-preflight.mjs

tmp="$(mktemp "$IMAGE_ENV.XXXXXX")"
sed "s|^DII_IMAGE=.*$|DII_IMAGE=$IMAGE|" "$IMAGE_ENV" > "$tmp"
chown root:root "$tmp"
chmod 0600 "$tmp"
mv "$tmp" "$IMAGE_ENV"

docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" up -d --remove-orphans identity
healthy=false
for _ in $(seq 1 30); do
  state="$(docker inspect --format '{{.State.Health.Status}}' metadusk-dii-production 2>/dev/null || true)"
  if [[ "$state" == "healthy" ]]; then healthy=true; break; fi
  if [[ "$state" == "unhealthy" ]]; then break; fi
  sleep 5
done
[[ "$healthy" == "true" ]] || die "DII container did not become healthy; rollback will be attempted"
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8788/health/ready >/dev/null
trap - ERR
echo "DII release $RELEASE_ID is healthy on the dedicated host."
