#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# First-party DII rollout is separate from the delegated/TradeMate deployment.
# Dry-run is the default. This helper never changes Cloudflare, VPC services or routes.

ROOT="${DII_RELEASE_DIR:-/opt/metadusk-dii/release/apps/identity-core}"
CONFIG_DIR="/etc/metadusk-dii"
IMAGE_ENV="$CONFIG_DIR/first-party-image.env"
IDENTITY_ENV="$CONFIG_DIR/first-party.env"
EGRESS_ENV="$CONFIG_DIR/first-party-egress.env"
APP_COMPOSE="$ROOT/deploy/docker-compose.first-party-production.yml"
EGRESS_COMPOSE="$ROOT/deploy/docker-compose.first-party-egress-production.yml"
REGION="${AWS_REGION:-eu-north-1}"
APPROVAL="${DII_FIRST_PARTY_DEPLOY_APPROVED:-false}"
MODE="${1:---check}"
WORKFLOW="Iamgetty/Metadusk-Identification-and-Verification-Center/.github/workflows/dii-production-image-publisher.yml"
REGEX='^[0-9]{12}\.dkr\.ecr\.eu-north-1\.amazonaws\.com/metadusk/dii-production@sha256:[a-f0-9]{64}$'

die() { echo "DII first-party deployment: $*" >&2; exit 1; }
[[ $# -le 1 && ( "$MODE" == "--check" || "$MODE" == "--apply" ) ]] || die "usage: $0 [--check|--apply]"
[[ "$REGION" == "eu-north-1" ]] || die "DII production is restricted to eu-north-1."

for file in "$IMAGE_ENV" "$IDENTITY_ENV" "$EGRESS_ENV" "$APP_COMPOSE" "$EGRESS_COMPOSE"; do
  [[ -f "$file" ]] || die "required file is missing: $file"
done
for file in "$IMAGE_ENV" "$IDENTITY_ENV" "$EGRESS_ENV"; do
  owner_mode="$(stat -c '%U:%a' "$file")"
  [[ "$owner_mode" == "root:600" || "$owner_mode" == "root:640" ]] || die "$(basename "$file") must be root-owned with mode 0600 or 0640"
done

read_exactly_one() {
  local name="$1" file="$2"
  local -a lines=()
  mapfile -t lines < <(grep -E "^$name=" "$file" || true)
  [[ ${#lines[@]} -eq 1 ]] || die "$file must contain exactly one $name entry"
  printf '%s' "${lines[0]#*=}"
}

IMAGE="$(read_exactly_one DII_IMAGE "$IMAGE_ENV")"
SOURCE_COMMIT="$(read_exactly_one DII_SOURCE_COMMIT "$IMAGE_ENV")"
BIND_ADDRESS="$(read_exactly_one DII_BIND_ADDRESS "$IMAGE_ENV")"
[[ "$IMAGE" =~ $REGEX ]] || die "DII_IMAGE must be an immutable digest in the dedicated eu-north-1 DII ECR repository"
[[ "$SOURCE_COMMIT" =~ ^[a-f0-9]{40}$ ]] || die "DII_SOURCE_COMMIT must be the exact 40-character source commit SHA"
[[ "$BIND_ADDRESS" == "10.80.1.64" ]] || die "DII_BIND_ADDRESS must match the dedicated DII private ENI"
grep -qx 'IDENTITY_PRODUCTION_RELEASE_APPROVED=true' "$IDENTITY_ENV" || die "first-party release requires explicit IDENTITY_PRODUCTION_RELEASE_APPROVED=true"
RELEASE_ID="$(read_exactly_one IDENTITY_PRODUCTION_RELEASE_ID "$IDENTITY_ENV")"
[[ "$RELEASE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$ ]] || die "first-party release ID is invalid"
grep -qx 'IDENTITY_RUNTIME_PROFILE=first-party-production' "$IDENTITY_ENV" || die "first-party runtime profile is required"
grep -qx 'IDENTITY_AUTHORITY=metadusk' "$IDENTITY_ENV" || die "Metadusk must remain the first-party identity authority"
grep -qx 'IDENTITY_AUTO_MIGRATE=false' "$IDENTITY_ENV" || die "automatic customer database migrations are forbidden"
grep -qx 'AWS_REGION=eu-north-1' "$IDENTITY_ENV" || die "first-party runtime must use eu-north-1"
grep -qx 'AWS_EC2_METADATA_DISABLED=true' "$IDENTITY_ENV" || die "identity runtime must not fall back to EC2 instance credentials"
grep -Fq 'DII_EGRESS_DATABASE_MODE: "disabled"' "$EGRESS_COMPOSE" || die "first-party AWS egress must keep database proxy mode disabled"
grep -qx 'DII_EGRESS_DATABASE_MODE=disabled' "$EGRESS_ENV" || die "first-party egress environment must keep database proxy mode disabled"
for name in IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN IDENTITY_AWS_WORKLOAD_ISSUER IDENTITY_AWS_WORKLOAD_KMS_KEY_ID IDENTITY_AWS_WORKLOAD_KMS_KID; do
  runtime_value="$(read_exactly_one "$name" "$IDENTITY_ENV")"
  egress_value="$(read_exactly_one "$name" "$EGRESS_ENV")"
  [[ "$runtime_value" == "$egress_value" ]] || die "$name must match exactly between first-party runtime and egress environments"
done
allowed_keys="$(read_exactly_one IDENTITY_KMS_ALLOWED_KEY_IDS "$EGRESS_ENV")"
for name in IDENTITY_KMS_ACTIVE_KEY_ID IDENTITY_KMS_NEXT_KEY_ID IDENTITY_AWS_WORKLOAD_KMS_KEY_ID; do
  key_id="$(read_exactly_one "$name" "$IDENTITY_ENV")"
  [[ ",$allowed_keys," == *",$key_id,"* ]] || die "first-party egress key allowlist must include $name"
done
if grep -Eq '^TRADEMATE_RDS_(HOST|PORT|PROXY_PORT)=' "$EGRESS_ENV"; then
  die "first-party egress environment must not contain TradeMate RDS settings"
fi

command -v docker >/dev/null || die "docker is unavailable"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"
command -v aws >/dev/null || die "AWS CLI is unavailable"
command -v gh >/dev/null || die "GitHub CLI is required to verify release attestations"
command -v curl >/dev/null || die "curl is unavailable"

COMPOSE=(docker compose --env-file "$IMAGE_ENV" -f "$EGRESS_COMPOSE" -f "$APP_COMPOSE")
"${COMPOSE[@]}" config --quiet || die "first-party production Compose configuration is invalid"

echo "First-party DII release candidate validated: $RELEASE_ID"
echo "Image digest: ${IMAGE##*@}"
echo "Source commit: $SOURCE_COMMIT"
echo "Private listener: $BIND_ADDRESS:8789"
echo "Region: $REGION"
if [[ "$MODE" == "--check" ]]; then
  echo "CHECK ONLY: no image pull, container change, service restart, or route change was performed."
  exit 0
fi
[[ "$APPROVAL" == "true" ]] || die "apply requires DII_FIRST_PARTY_DEPLOY_APPROVED=true in the invoking environment"

OLD_IMAGE=""
if docker inspect metadusk-dii-first-party-identity >/dev/null 2>&1; then
  OLD_IMAGE="$(docker inspect --format '{{.Config.Image}}' metadusk-dii-first-party-identity)"
  [[ "$OLD_IMAGE" =~ $REGEX ]] || die "running first-party image is not pinned to an immutable DII digest; refusing automatic replacement"
  for name in metadusk-dii-first-party-aws-egress metadusk-dii-first-party-email-egress; do
    if docker inspect "$name" >/dev/null 2>&1; then
      service_image="$(docker inspect --format '{{.Config.Image}}' "$name")"
      [[ "$service_image" == "$OLD_IMAGE" ]] || die "existing first-party service images do not share one release digest; refusing partial rollback"
    fi
  done
fi

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "${IMAGE%%/*}"
IMAGE_URI="oci://$IMAGE"
echo "Verifying signed SLSA provenance for the exact image digest and source commit."
gh attestation verify "$IMAGE_URI" --repo Iamgetty/Metadusk-Identification-and-Verification-Center --signer-workflow "$WORKFLOW" --source-ref refs/heads/main --source-digest "$SOURCE_COMMIT" || die "image provenance attestation verification failed"
echo "Verifying the SPDX SBOM attestation for the exact image digest."
gh attestation verify "$IMAGE_URI" --repo Iamgetty/Metadusk-Identification-and-Verification-Center --signer-workflow "$WORKFLOW" --predicate-type https://spdx.dev/Document/v2.3 || die "image SBOM attestation verification failed"
docker pull "$IMAGE"

# Static first-party preflight runs against the exact immutable candidate.
"${COMPOSE[@]}" run --rm --no-deps --entrypoint node identity-first-party scripts/self-hosted-preflight.mjs

CHANGED=false
rollback() {
  status=$?
  trap - EXIT
  if [[ "$CHANGED" == "true" ]]; then
    echo "First-party DII deployment failed; restoring the previous service image where available." >&2
    if [[ -n "$OLD_IMAGE" ]]; then
      DII_IMAGE="$OLD_IMAGE" "${COMPOSE[@]}" up -d dii-first-party-aws-egress dii-first-party-email-egress identity-first-party || true
    else
      "${COMPOSE[@]}" rm -sf identity-first-party dii-first-party-email-egress dii-first-party-aws-egress || true
    fi
  fi
  exit "$status"
}
trap rollback EXIT

# Start only DII-dedicated egress services; no TradeMate DB proxy is included.
CHANGED=true
"${COMPOSE[@]}" up -d dii-first-party-aws-egress dii-first-party-email-egress

# Qualification is deliberately run with release approval false; it verifies the real
# customer DB, KMS/workload OIDC, State Authority witness and email provider without
# applying customer schema changes or sending email.
"${COMPOSE[@]}" run --rm --no-deps -e IDENTITY_PRODUCTION_RELEASE_APPROVED=false --entrypoint node identity-first-party scripts/qualify-first-party-production.mjs

"${COMPOSE[@]}" up -d identity-first-party
healthy=false
for _ in $(seq 1 30); do
  state="$(docker inspect --format '{{.State.Health.Status}}' metadusk-dii-first-party-identity 2>/dev/null || true)"
  if [[ "$state" == "healthy" ]]; then healthy=true; break; fi
  if [[ "$state" == "unhealthy" ]]; then break; fi
  sleep 5
done
[[ "$healthy" == "true" ]] || die "first-party DII container did not become healthy; rollback will be attempted"
curl --fail --silent --show-error --max-time 5 "http://$BIND_ADDRESS:8789/health/ready" >/dev/null

trap - EXIT
echo "First-party DII release $RELEASE_ID is healthy on the dedicated private listener."
echo "No Cloudflare VPC service, Worker binding, route, DNS or public traffic was changed."
