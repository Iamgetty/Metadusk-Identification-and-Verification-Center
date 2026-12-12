#!/usr/bin/env bash
# Packer provisioner for the MTS host golden image. All downloaded release
# artifacts are checksum-pinned through required Packer variables.
set -Eeuo pipefail
umask 022

: "${AL2023_RELEASE_VERSION:?Exact AL2023 repository release snapshot required}"
: "${DOCKER_PACKAGE_VERSION:?Exact AL2023 Docker package version required}"
: "${AWS_CLI_VERSION:?Pinned AWS CLI version required}"
: "${AWS_CLI_SHA256:?AWS CLI checksum required}"
: "${GH_VERSION:?Pinned GitHub CLI version required}"
: "${GH_SHA256:?GitHub CLI checksum required}"
: "${CLOUDFLARED_VERSION:?Pinned cloudflared version required}"
: "${CLOUDFLARED_SHA256:?cloudflared checksum required}"

for digest in "$AWS_CLI_SHA256" "$GH_SHA256" "$CLOUDFLARED_SHA256"; do
  [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || { echo "Invalid SHA-256 input" >&2; exit 2; }
done
[[ "$AWS_CLI_VERSION" =~ ^2\.[0-9]+\.[0-9]+$ ]]
[[ "$GH_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$CLOUDFLARED_VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$AL2023_RELEASE_VERSION" =~ ^2023\.[0-9]+\.[0-9]{8}$ ]]
[[ "$DOCKER_PACKAGE_VERSION" =~ ^[0-9A-Za-z._+:-]+$ ]]

if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "MTS host AMI build requires x86_64." >&2
  exit 2
fi
source /etc/os-release
[[ "$ID" == "amzn" && "$VERSION_ID" == 2023* ]] || {
  echo "Source AMI must be Amazon Linux 2023." >&2
  exit 2
}

dnf --releasever="$AL2023_RELEASE_VERSION" install -y --setopt=install_weak_deps=False "docker-${DOCKER_PACKAGE_VERSION}" curl unzip tar gzip
install -d -o root -g root -m 0755 /etc/docker
cat > /etc/docker/daemon.json <<'DOCKER_CONFIG'
{
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "local",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
DOCKER_CONFIG
chmod 0644 /etc/docker/daemon.json
systemctl enable docker
systemctl enable amazon-ssm-agent
systemctl start docker
systemctl start amazon-ssm-agent

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

# AWS CLI v2: pin both version and vendor-published archive digest.
curl --fail --silent --show-error --location \
  "https://awscli.amazonaws.com/awscli-exe-linux-x86_64-${AWS_CLI_VERSION}.zip" \
  --output awscliv2.zip
printf '%s  %s\n' "$AWS_CLI_SHA256" awscliv2.zip | sha256sum --check --status
unzip -q awscliv2.zip
./aws/install --update
/usr/local/bin/aws --version | grep -F "aws-cli/${AWS_CLI_VERSION} "

# GitHub CLI: the version and exact Linux amd64 archive digest are required.
gh_archive="gh_${GH_VERSION}_linux_amd64.tar.gz"
curl --fail --silent --show-error --location \
  "https://github.com/cli/cli/releases/download/v${GH_VERSION}/${gh_archive}" \
  --output "$gh_archive"
printf '%s  %s\n' "$GH_SHA256" "$gh_archive" | sha256sum --check --status
tar -xzf "$gh_archive"
install -o root -g root -m 0755 "gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/bin/gh
/usr/local/bin/gh --version | head -n 1 | grep -F "gh version ${GH_VERSION}"

# cloudflared: require the exact binary digest and token-file-capable release.
cloudflared_tag="$CLOUDFLARED_VERSION"
[[ "$cloudflared_tag" == v* ]] || cloudflared_tag="v${cloudflared_tag}"
curl --fail --silent --show-error --location \
  "https://github.com/cloudflare/cloudflared/releases/download/${cloudflared_tag}/cloudflared-linux-amd64" \
  --output cloudflared-linux-amd64
printf '%s  %s\n' "$CLOUDFLARED_SHA256" cloudflared-linux-amd64 | sha256sum --check --status
install -o root -g root -m 0755 cloudflared-linux-amd64 /usr/local/bin/cloudflared
/usr/local/bin/cloudflared --version | grep -F "$CLOUDFLARED_VERSION"

# Runtime preflight. No tunnel token, AWS credential, customer data, or
# production configuration is baked into this image.
command -v docker >/dev/null
command -v aws >/dev/null
command -v gh >/dev/null
command -v cloudflared >/dev/null
command -v curl >/dev/null
command -v sha256sum >/dev/null
systemctl is-enabled docker
systemctl is-enabled amazon-ssm-agent
docker --version
aws --version
gh --version
gh attestation verify --help 2>&1 | grep -q -- '--custom-trusted-root'
gh attestation download --help >/dev/null
cloudflared tunnel run --help 2>&1 | grep -q -- '--token-file'

install -d -o root -g root -m 0755 /opt/metadusk/mts
install -d -o root -g root -m 0700 /etc/cloudflared
# Do not bake shell history or credentials into the AMI. Packer manages its
# ephemeral communicator key lifecycle after this provisioner completes.
rm -f /home/ec2-user/.bash_history /root/.bash_history
rm -rf "$work"
trap - EXIT
dnf clean all
rm -rf /var/cache/dnf
