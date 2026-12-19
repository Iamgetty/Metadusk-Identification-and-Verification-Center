#!/usr/bin/env bash
set -euo pipefail

container="metadusk-dii-production-vpc-cloudflared"
network="${DII_CLOUDFLARED_ORIGIN_NETWORK:-metadusk-dii-production}"

for attempt in $(seq 1 30); do
  running="$(docker inspect --format '{{.State.Running}}' "$container" 2>/dev/null || true)"
  if [[ "$running" == "true" ]]; then
    if docker network inspect "$network" >/dev/null 2>&1; then
      docker network connect "$network" "$container"
      exit 0
    fi
  fi
  sleep 1
done

echo "DII tunnel container or production origin network did not become ready; origin network was not attached." >&2
exit 1
