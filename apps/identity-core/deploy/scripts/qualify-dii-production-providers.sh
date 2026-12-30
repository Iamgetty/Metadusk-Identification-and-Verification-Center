#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR=/etc/metadusk-dii
ROOT="${DII_RELEASE_DIR:-/opt/metadusk-dii/release/apps/identity-core}"
COMPOSE_FILE="$ROOT/deploy/docker-compose.first-party-production.yml"
IDENTITY_ENV="$CONFIG_DIR/identity.env"
IMAGE_ENV="$CONFIG_DIR/image.env"

[[ "$(id -u)" -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
for file in "$IDENTITY_ENV" "$IMAGE_ENV"; do
  [[ -f "$file" && ! -L "$file" ]] || { echo "Required protected DII configuration file is missing." >&2; exit 1; }
  [[ "$(stat -c '%u' "$file")" == "0" ]] || { echo "DII configuration file must be root-owned." >&2; exit 1; }
  mode="$(stat -c '%a' "$file")"
  (( (8#$mode & 077) == 0 )) || { echo "DII configuration file permissions are too broad." >&2; exit 1; }
done
[[ -f "$COMPOSE_FILE" ]] || { echo "DII production Compose file is missing." >&2; exit 1; }
RELEASE_ID="$(sed -n 's/^IDENTITY_PRODUCTION_RELEASE_ID=//p' "$IDENTITY_ENV" | head -n1)"
[[ "$RELEASE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$ ]] || { echo "Approved first-party release ID is missing." >&2; exit 1; }
export DII_RELEASE_ID="$RELEASE_ID"
export DII_MAS_BIND_ADDRESS=10.80.1.64

cd "$ROOT"
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE_FILE" config --quiet
echo "Running read-only first-party standalone preflight; no service deployment or Worker change will occur."
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE_FILE" run --rm --no-deps --entrypoint node identity scripts/self-hosted-preflight.mjs
