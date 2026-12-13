#!/usr/bin/env bash
set -euo pipefail

: "${AWS_REGION:=eu-north-1}"
: "${DII_CLOUDFLARE_TUNNEL_SECRET_ID:=metadusk/dii/production/cloudflare-tunnel-token}"
command -v aws >/dev/null
command -v python3 >/dev/null
getent group cloudflared >/dev/null || groupadd --system cloudflared
id cloudflared >/dev/null 2>&1 || useradd --system --gid cloudflared --home-dir /nonexistent --shell /sbin/nologin cloudflared
install -d -o root -g cloudflared -m 0750 /etc/cloudflared-dii
temporary="$(mktemp /etc/cloudflared-dii/token.XXXXXX)"
trap 'rm -f "$temporary"' EXIT
aws secretsmanager get-secret-value \
  --region "$AWS_REGION" \
  --secret-id "$DII_CLOUDFLARE_TUNNEL_SECRET_ID" \
  --query SecretString --output text > "$temporary"
python3 - "$temporary" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
value = path.read_bytes().rstrip(b"\\r\\n")
if not (100 <= len(value) <= 8192) or any(byte in value for byte in b"\\r\\n\\t "):
    raise SystemExit("Tunnel credential is missing or malformed; no value was printed.")
path.write_bytes(value)
PY
install -o root -g cloudflared -m 0640 "$temporary" /etc/cloudflared-dii/token
restorecon -RF /etc/cloudflared-dii 2>/dev/null || true
echo "DII Cloudflare Tunnel credential installed with restricted permissions."
