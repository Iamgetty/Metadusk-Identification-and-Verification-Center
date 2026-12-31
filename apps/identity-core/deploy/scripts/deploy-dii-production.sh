#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Fail-closed deployment helper for the dedicated DII host.
# Dry-run is the default; apply requires a separate approval environment flag.

ROOT="${DII_RELEASE_DIR:-/opt/metadusk-dii/release/apps/identity-core}"
CONFIG_DIR="/etc/metadusk-dii"
IMAGE_ENV="$CONFIG_DIR/image.env"
IDENTITY_ENV="$CONFIG_DIR/identity.env"
COMPOSE="$ROOT/deploy/docker-compose.first-party-production.yml"
REGION="${AWS_REGION:-eu-north-1}"
APPROVAL="${DII_PRODUCTION_DEPLOY_APPROVED:-false}"
MODE="${1:---check}"

die() { echo "DII deployment: $*" >&2; exit 1; }
[[ $# -le 1 && ( "$MODE" == "--check" || "$MODE" == "--apply" ) ]] || die "usage: $0 [--check|--apply]"

for file in "$IMAGE_ENV" "$IDENTITY_ENV" "$COMPOSE"; do
  [[ -f "$file" ]] || die "required file is missing: $file"
done
[[ "$(stat -c '%U:%a' "$IDENTITY_ENV")" == "root:600" || "$(stat -c '%U:%a' "$IDENTITY_ENV")" == "root:640" ]] || die "identity.env must be root-owned with mode 0600 or 0640"
[[ "$(stat -c '%U:%a' "$IMAGE_ENV")" == "root:600" || "$(stat -c '%U:%a' "$IMAGE_ENV")" == "root:640" ]] || die "image.env must be root-owned with mode 0600 or 0640"

mapfile -t image_lines < <(grep -E '^DII_IMAGE=' "$IMAGE_ENV" || true)
[[ ${#image_lines[@]} -eq 1 ]] || die "image.env must contain exactly one DII_IMAGE entry"
IMAGE="${image_lines[0]#DII_IMAGE=}"
mapfile -t source_lines < <(grep -E '^DII_SOURCE_COMMIT=' "$IMAGE_ENV" || true)
[[ ${#source_lines[@]} -eq 1 ]] || die "image.env must contain exactly one DII_SOURCE_COMMIT entry"
SOURCE_COMMIT="${source_lines[0]#DII_SOURCE_COMMIT=}"
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]] || die "DII_SOURCE_COMMIT must be the exact 40-character source commit SHA"
mapfile -t bind_lines < <(grep -E '^DII_BIND_ADDRESS=' "$IMAGE_ENV" || true)
[[ ${#bind_lines[@]} -eq 1 ]] || die "image.env must contain exactly one DII_BIND_ADDRESS entry"
BIND_ADDRESS="${bind_lines[0]#DII_BIND_ADDRESS=}"
[[ "$BIND_ADDRESS" == "10.80.1.64" ]] || die "DII_BIND_ADDRESS must match the dedicated DII private ENI"
REGEX='^([0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com|[0-9]{12}\.dkr-ecr\.[a-z0-9-]+\.on\.aws)/metadusk/dii-production@sha256:[a-f0-9]{64}$'
[[ "$IMAGE" =~ $REGEX ]] || die "DII_IMAGE must be an immutable digest in the dedicated DII ECR repository"

grep -qx 'IDENTITY_PRODUCTION_RELEASE_APPROVED=true' "$IDENTITY_ENV" || die "identity.env must explicitly approve the release"
RELEASE_ID="$(sed -n 's/^IDENTITY_PRODUCTION_RELEASE_ID=//p' "$IDENTITY_ENV" | head -n1)"
[[ "$RELEASE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$ ]] || die "identity.env has no valid production release ID"
# Compose interpolation for the canonical first-party standalone profile.
export DII_RELEASE_ID="$RELEASE_ID"
export DII_MAS_BIND_ADDRESS="$BIND_ADDRESS"

command -v docker >/dev/null || die "docker is unavailable"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"
command -v aws >/dev/null || die "AWS CLI is unavailable"
command -v curl >/dev/null || die "curl is unavailable"
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" config --quiet || die "production Compose configuration is invalid"

echo "DII release candidate validated: $RELEASE_ID"
echo "Image digest: ${IMAGE##*@}"
echo "Region: $REGION"
if [[ "$MODE" == "--check" ]]; then
  echo "CHECK ONLY: no image pull, container change, or service restart was performed."
  exit 0
fi
[[ "$APPROVAL" == "true" ]] || die "apply requires DII_PRODUCTION_DEPLOY_APPROVED=true in the invoking environment"

OLD_IMAGE=""
if docker inspect metadusk-dii-production >/dev/null 2>&1; then
  OLD_IMAGE="$(docker inspect --format '{{.Config.Image}}' metadusk-dii-production)"
  [[ "$OLD_IMAGE" =~ $REGEX ]] || die "running container image is not a pinned DII production digest; refusing automatic replacement"
fi

BACKUP="$(mktemp "$CONFIG_DIR/image.env.rollback.XXXXXX")"
CANDIDATE="$(mktemp "$CONFIG_DIR/image.env.candidate.XXXXXX")"
cp --preserve=mode,ownership "$IMAGE_ENV" "$BACKUP"
sed "s|^DII_IMAGE=.*$|DII_IMAGE=$IMAGE|" "$IMAGE_ENV" > "$CANDIDATE"
chown root:root "$BACKUP" "$CANDIDATE"
chmod 0600 "$BACKUP" "$CANDIDATE"
COMMITTED=false

rollback() {
  status=$?
  trap - EXIT
  if [[ "$COMMITTED" == "true" ]]; then
    echo "DII deployment failed; restoring the previous image configuration." >&2
    mv "$BACKUP" "$IMAGE_ENV"
    if [[ -n "$OLD_IMAGE" ]]; then
      docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" up -d identity || true
    else
      docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" down || true
    fi
  else
    rm -f "$BACKUP"
  fi
  rm -f "$CANDIDATE"
  exit "$status"
}
trap rollback EXIT

command -v gh >/dev/null || die "GitHub CLI is required to verify release attestations"
export AWS_USE_DUALSTACK_ENDPOINT=true
aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "${IMAGE%%/*}"
IMAGE_URI="oci://$IMAGE"
WORKFLOW="Iamgetty/Metadusk-Identification-and-Verification-Center/.github/workflows/dii-production-image-publisher.yml"
echo "Verifying signed SLSA provenance for the exact image digest and source commit."
gh attestation verify "$IMAGE_URI" --repo Iamgetty/Metadusk-Identification-and-Verification-Center --signer-workflow "$WORKFLOW" --source-ref refs/heads/main --source-digest "$SOURCE_COMMIT" || die "image provenance attestation verification failed"
echo "Verifying the SPDX SBOM attestation for the exact image digest."
gh attestation verify "$IMAGE_URI" --repo Iamgetty/Metadusk-Identification-and-Verification-Center --signer-workflow "$WORKFLOW" --predicate-type https://spdx.dev/Document/v2.3 || die "image SBOM attestation verification failed"
docker pull "$IMAGE"

# First-party standalone has its own State Authority and MAS trust modules.
# The delegated customer-provider qualifier is intentionally not used here.
# Startup preflight and the container readiness check validate this profile.
docker compose --env-file "$CANDIDATE" -f "$COMPOSE" run --rm --no-deps --entrypoint node identity scripts/self-hosted-preflight.mjs

mv "$CANDIDATE" "$IMAGE_ENV"
COMMITTED=true
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE" up -d identity

healthy=false
for _ in $(seq 1 30); do
  state="$(docker inspect --format '{{.State.Health.Status}}' metadusk-dii-production 2>/dev/null || true)"
  if [[ "$state" == "healthy" ]]; then healthy=true; break; fi
  if [[ "$state" == "unhealthy" ]]; then break; fi
  sleep 5
done
[[ "$healthy" == "true" ]] || die "DII container did not become healthy; rollback will be attempted"
curl --fail --silent --show-error --max-time 5 "http://$BIND_ADDRESS:8788/health/ready" >/dev/null

rm -f "$BACKUP"
trap - EXIT
echo "DII release $RELEASE_ID is healthy on the dedicated host."
