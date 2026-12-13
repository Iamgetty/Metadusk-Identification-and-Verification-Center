#!/usr/bin/env bash
# Configure the already-approved shared Cloudflare tunnel on the MTS host.
# Run locally on the dedicated host after the preserved service-directory origin IP passes readiness.
set -Eeuo pipefail
umask 077

: "${CLOUDFLARE_TUNNEL_TOKEN_PARAMETER_ARN:?Exact SecureString parameter ARN is required}"
: "${CLOUDFLARE_TUNNEL_ID:?Existing approved tunnel UUID is required}"

[[ "$CLOUDFLARE_TUNNEL_TOKEN_PARAMETER_ARN" =~ ^arn:aws:ssm:eu-north-1:[0-9]{12}:parameter/[A-Za-z0-9_./-]+$ ]]
[[ "$CLOUDFLARE_TUNNEL_ID" == "2223bd35-8b99-424b-961b-7c1e32d46ffb" ]]
command -v aws >/dev/null
command -v cloudflared >/dev/null
command -v systemctl >/dev/null
command -v curl >/dev/null
curl --fail --silent http://172.21.0.5:8080/health/ready >/dev/null
cloudflared tunnel run --help 2>&1 | grep -q -- '--token-file'
cloudflared tunnel run --help 2>&1 | grep -q -- '--edge-ip-version'
cloudflared tunnel run --help 2>&1 | grep -q -- '--protocol'
CLOUDFLARED_BIN="$(command -v cloudflared)"

install -d -o root -g root -m 0700 /etc/cloudflared
TOKEN_FILE="$(mktemp /etc/cloudflared/token.XXXXXX)"
trap 'rm -f "$TOKEN_FILE"' EXIT
aws ssm get-parameter \
  --name "$CLOUDFLARE_TUNNEL_TOKEN_PARAMETER_ARN" \
  --with-decryption \
  --query 'Parameter.Value' \
  --output text > "$TOKEN_FILE"
test -s "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"
chown root:root "$TOKEN_FILE"
install -o root -g root -m 0600 "$TOKEN_FILE" /etc/cloudflared/tunnel-token
rm -f "$TOKEN_FILE"
trap - EXIT

cat > /etc/systemd/system/cloudflared-mts.service <<'UNIT'
[Unit]
Description=Cloudflare Tunnel connector for Metadusk MTS production origin 172.21.0.5:8080
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=@CLOUDFLARED_BIN@ tunnel --no-autoupdate --protocol http2 --edge-ip-version 6 run --token-file /etc/cloudflared/tunnel-token
Restart=always
RestartSec=5
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/cloudflared/tunnel-token
CapabilityBoundingSet=
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
UNIT
sed -i "s|@CLOUDFLARED_BIN@|$CLOUDFLARED_BIN|" /etc/systemd/system/cloudflared-mts.service

systemctl daemon-reload
systemctl enable cloudflared-mts.service
# Deliberately do not start it here. Operator starts it only after checking
# the existing shared tunnel's remotely-managed MTS origin configuration.
echo "Cloudflare MTS connector unit installed; not started."
