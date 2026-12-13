#!/usr/bin/env bash
set -euo pipefail

readonly deploy_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly compose_file="${deploy_dir}/../docker-compose.delegated-production.yml"
readonly compose_env=/etc/metadusk-dii/compose.env
readonly identity_env=/etc/metadusk-dii/identity.env
readonly tunnel_token=/etc/metadusk-dii/secrets/cloudflare-tunnel-token
readonly cloudflared_image=cloudflare/cloudflared@sha256:cfe98613e211b393c5dd7dfd7adc4d302a16d87d7601b5f193edf343cc1e0254

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

require_root_file() {
  local path="$1"
  local expected_mode="$2"
  [[ -f "$path" && ! -L "$path" ]] || fail "Required regular file is missing: $path"
  [[ "$(stat -c '%u:%g:%a' "$path")" == "0:0:$expected_mode" ]] || fail "Unsafe ownership or mode on $path"
}

command -v docker >/dev/null 2>&1 || fail "Docker is not installed"
docker compose version >/dev/null 2>&1 || fail "Docker Compose plugin is unavailable"
require_root_file "$compose_env" 600
require_root_file "$identity_env" 600
require_root_file "$tunnel_token" 400
[[ "$(stat -c '%u:%g:%a' /etc/metadusk-dii/secrets)" == "0:0:700" ]] || fail "Tunnel secret directory must be root-only mode 0700"

image_ref="$(sed -n 's/^DII_IMAGE=//p' "$compose_env")"
[[ "$image_ref" =~ @sha256:[a-f0-9]{64}$ ]] || fail "DII_IMAGE must be pinned by immutable SHA-256 digest"
docker image inspect "$image_ref" >/dev/null 2>&1 || fail "Pinned DII image is not present locally"
docker image inspect "$cloudflared_image" >/dev/null 2>&1 || fail "Pinned cloudflared image is not present locally"

for expected in \
  'NODE_ENV=production' \
  'IDENTITY_RUNTIME_PROFILE=delegated-production' \
  'IDENTITY_AUTHORITY=customer' \
  'IDENTITY_PERSISTENCE=memory' \
  'IDENTITY_AUTO_MIGRATE=false' \
  'IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true' \
  'IDENTITY_SELF_HOSTED_NETWORK_MODE=systemd' \
  'HOST=127.0.0.1' \
  'IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc' \
  'IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:remote-http' \
  'IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:cloudflare-remote' \
  'IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:redis'; do
  grep -Fxq "$expected" "$identity_env" || fail "Required delegated-production setting is absent: ${expected%%=*}"
done

for name in IDENTITY_ISSUER IDENTITY_TOKEN_AUDIENCES IDENTITY_CUSTOMER_TENANT_ID IDENTITY_OIDC_ISSUER IDENTITY_OIDC_CLIENT_ID IDENTITY_OIDC_CLIENT_SECRET IDENTITY_OIDC_REDIRECT_URI IDENTITY_OIDC_SESSION_ENCRYPTION_KEY IDENTITY_CUSTOMER_METADATA_API_URL IDENTITY_CUSTOMER_METADATA_API_TOKEN IDENTITY_SIGNER_URL IDENTITY_SIGNER_SHARED_SECRET IDENTITY_SIGNING_PUBLIC_KEYS_JSON IDENTITY_RATE_LIMIT_REDIS_URL IDENTITY_RATE_LIMIT_TENANT_ID IDENTITY_RATE_LIMIT_HMAC_KEY; do
  value="$(sed -n "s/^$name=//p" "$identity_env" | tail -n 1)"
  [[ -n "$value" ]] || fail "Required delegated-production setting is absent: $name"
  case "$value" in
    *replace-with*|*inject-from-secret-manager*|*inject-32-byte*|*inject-public-only*|*example.com*|*example.workers.dev*|*your-customer-application*|*username:password*)
      fail "Delegated-production setting still contains a template placeholder: $name"
      ;;
  esac
done

tenant_id="$(sed -n 's/^IDENTITY_CUSTOMER_TENANT_ID=//p' "$identity_env" | tail -n 1)"
rate_tenant_id="$(sed -n 's/^IDENTITY_RATE_LIMIT_TENANT_ID=//p' "$identity_env" | tail -n 1)"
[[ "$tenant_id" == "$rate_tenant_id" ]] || fail "Identity and distributed rate-limiter tenant IDs must match"

metadata_url="$(sed -n 's/^IDENTITY_CUSTOMER_METADATA_API_URL=//p' "$identity_env" | tail -n 1)"
signer_url="$(sed -n 's/^IDENTITY_SIGNER_URL=//p' "$identity_env" | tail -n 1)"
oidc_issuer="$(sed -n 's/^IDENTITY_OIDC_ISSUER=//p' "$identity_env" | tail -n 1)"
[[ "$metadata_url" == https://* && "$signer_url" == https://* && "$oidc_issuer" == https://* ]] || fail "OIDC, metadata and signer endpoints must use HTTPS"
redis_url="$(sed -n 's/^IDENTITY_RATE_LIMIT_REDIS_URL=//p' "$identity_env" | tail -n 1)"
[[ "$redis_url" == rediss://* ]] || fail "Remote Redis rate-limiter endpoint must use TLS (rediss://)"

for forbidden in DATABASE_URL IDENTITY_DATABASE_URL TRADEMATE_IDENTITY_DATABASE_URL IDENTITY_CUSTOMER_DATABASE_URL; do
  if grep -Eq "^(${forbidden})=.+$" "$identity_env"; then
    fail "Database connection variable must be absent in delegated production: $forbidden"
  fi
done

docker compose --env-file "$compose_env" -f "$compose_file" config --quiet
printf '%s\n' \
  "PASS: protected runtime files and tunnel token permissions" \
  "PASS: immutable application and cloudflared images are available locally" \
  "PASS: delegated-only provider profile; no DII database configuration" \
  "PASS: Compose configuration is valid" \
  "No containers were started or changed."
