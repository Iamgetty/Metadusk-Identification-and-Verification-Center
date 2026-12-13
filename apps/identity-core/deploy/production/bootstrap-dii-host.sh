#!/usr/bin/env bash
# Idempotent bootstrap for an approved DII production EC2 host.
# Run only through Systems Manager on a host launched from the DII launch template.
set -Eeuo pipefail
umask 077

readonly EXPECTED_ACCOUNT_ID="661406600284"
readonly EXPECTED_REGION="eu-north-1"
readonly LOCK_FILE="/run/lock/metadusk-dii-bootstrap.lock"
readonly DOCKER_CONFIG="/etc/docker/daemon.json"

log() { printf '[dii-bootstrap] %s\n' "$*"; }
fail() { log "ERROR: $*"; exit 1; }

[[ "$(id -u)" -eq 0 ]] || fail "must run as root"
[[ -r /etc/os-release ]] || fail "cannot identify operating system"
. /etc/os-release
[[ "${ID:-}" == "amzn" && "${VERSION_ID:-}" == 2023* ]] || fail "Amazon Linux 2023 is required"

mkdir -p "$(dirname "$LOCK_FILE")"
exec 9>"$LOCK_FILE"
flock -n 9 || fail "another DII bootstrap process is running"

export AWS_DEFAULT_REGION="$EXPECTED_REGION"
export AWS_REGION="$EXPECTED_REGION"

command -v aws >/dev/null 2>&1 || dnf install -y awscli-2
command -v curl >/dev/null 2>&1 || dnf install -y curl
command -v jq >/dev/null 2>&1 || dnf install -y jq

# Confirm that this host is using the intended AWS account and an attached role.
account_id="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" || fail "instance profile credentials are unavailable"
[[ "$account_id" == "$EXPECTED_ACCOUNT_ID" ]] || fail "unexpected AWS account identity"

# Amazon Linux 2023 normally ships the SSM agent; install it if this image variant does not.
if ! rpm -q amazon-ssm-agent >/dev/null 2>&1; then
  dnf install -y amazon-ssm-agent
fi
systemctl enable --now amazon-ssm-agent
systemctl is-active --quiet amazon-ssm-agent || fail "SSM agent is not active"

dnf install -y docker
install -d -m 0755 /etc/docker
if [[ -e "$DOCKER_CONFIG" ]]; then
  cp -a "$DOCKER_CONFIG" "${DOCKER_CONFIG}.pre-dii-bootstrap.$(date -u +%Y%m%dT%H%M%SZ)"
fi
cat >"$DOCKER_CONFIG" <<'JSON'
{
  "live-restore": true,
  "log-driver": "local",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
JSON
chmod 0644 "$DOCKER_CONFIG"
systemctl enable --now docker
systemctl is-active --quiet docker || fail "Docker daemon is not active"

# Do not grant the ec2-user membership in the docker group: Docker control is root-equivalent.
# Do not pull images or retrieve secrets here. Those actions require the reviewed deployment
# manifest and the dedicated SSM token-retrieval document.
docker info --format '{{.ServerVersion}}' >/dev/null || fail "Docker daemon health check failed"

log "PASS: account identity, SSM agent and Docker are ready"
log "No application image was pulled; no container was started; no secret was retrieved."
