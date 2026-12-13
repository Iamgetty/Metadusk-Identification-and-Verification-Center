#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR=/etc/metadusk-dii
ROOT="${DII_RELEASE_DIR:-/opt/metadusk-dii/release/apps/identity-core}"
COMPOSE_FILE="$ROOT/deploy/docker-compose.production.yml"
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

cd "$ROOT"
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE_FILE" config --quiet
echo "Running read-only production provider qualification; no service deployment or Worker change will occur."
docker compose --env-file "$IMAGE_ENV" -f "$COMPOSE_FILE" run --rm --no-deps --entrypoint node identity scripts/qualify-production-providers.mjs
