#!/usr/bin/env bash
# Packer provisioner for the MTS host golden image. All downloaded release
# artifacts are checksum-pinned through required Packer variables.
set -Eeuo pipefail
umask 022

: "${AL2023_RELEASE_VERSION:?Exact AL2023 repository release snapshot required}"
: "${DOCKER_PACKAGE_VERSION:?Exact AL2023 Docker package version required}"
: "${AWS_CLI_VERSION:?Pinned AWS CLI version required}"
: "${GH_VERSION:?Pinned GitHub CLI version required}"
: "${GH_SHA256:?GitHub CLI checksum required}"
: "${CLOUDFLARED_VERSION:?Pinned cloudflared version required}"
: "${CLOUDFLARED_SHA256:?cloudflared checksum required}"

for digest in "$GH_SHA256" "$CLOUDFLARED_SHA256"; do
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

# Replace AL2023 gnupg2-minimal with the exact full package so gpg-agent can verify the AWS CLI detached signature.
dnf --releasever="$AL2023_RELEASE_VERSION" install -y --allowerasing --setopt=install_weak_deps=False "docker-${DOCKER_PACKAGE_VERSION}" "gnupg2-2.3.7-1.amzn2023.0.9"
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

# AWS CLI v2: verify the versioned vendor archive with AWS's published
# signing key. The exact primary-key fingerprint is pinned below; a good
# signature from any other key is rejected.
cat > aws-cli-public-key.asc <<'AWS_CLI_PUBLIC_KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBF2Cr7UBEADJZHcgusOJl7ENSyumXh85z0TRV0xJorM2B/JL0kHOyigQluUG
ZMLhENaG0bYatdrKP+3H91lvK050pXwnO/R7fB/FSTouki4ciIx5OuLlnJZIxSzx
PqGl0mkxImLNbGWoi6Lto0LYxqHN2iQtzlwTVmq9733zd3XfcXrZ3+LblHAgEt5G
TfNxEKJ8soPLyWmwDH6HWCnjZ/aIQRBTIQ05uVeEoYxSh6wOai7ss/KveoSNBbYz
gbdzoqI2Y8cgH2nbfgp3DSasaLZEdCSsIsK1u05CinE7k2qZ7KgKAUIcT/cR/grk
C6VwsnDU0OUCideXcQ8WeHutqvgZH1JgKDbznoIzeQHJD238GEu+eKhRHcz8/jeG
94zkcgJOz3KbZGYMiTh277Fvj9zzvZsbMBCedV1BTg3TqgvdX4bdkhf5cH+7NtWO
lrFj6UwAsGukBTAOxC0l/dnSmZhJ7Z1KmEWilro/gOrjtOxqRQutlIqG22TaqoPG
fYVN+en3Zwbt97kcgZDwqbuykNt64oZWc4XKCa3mprEGC3IbJTBFqglXmZ7l9ywG
EEUJYOlb2XrSuPWml39beWdKM8kzr1OjnlOm6+lpTRCBfo0wa9F8YZRhHPAkwKkX
XDeOGpWRj4ohOx0d2GWkyV5xyN14p2tQOCdOODmz80yUTgRpPVQUtOEhXQARAQAB
tCFBV1MgQ0xJIFRlYW0gPGF3cy1jbGlAYW1hem9uLmNvbT6JAlQEEwEIAD4CGwMF
CwkIBwIGFQoJCAsCBBYCAwECHgECF4AWIQT7Xbd/1cEYuAURraimMQrMRnJHXAUC
akV0ygUJDqP4lQAKCRCmMQrMRnJHXFHjD/9eyZLYcKuQOlLvtqSDtUBiEZf6ZZjM
i3ygYH8rJNtuToUH+HvSpe819urJCquXhDrlK6N+aqW0hCLtNABJG/vsafIgvIYJ
hSGgpgtNnQyMV1jViRWqPjbouw8OkYKBThUfT1i2Y+wn58ifs6ODBCmTexWtXspA
Si+Gt49xDOW0APmbOPnI+a4HJW6tVEo6MWS0WjzpiBayR3d1A4pt4YrPfSdDgpLo
h2SLQqlRqvvVZJaWBjhkErNFpfsBA06sDcPEOb0G8LBUbR4WOcdvhe5LubJbZuxC
AG9kNPCVeQP1ixwjgjXKysaxeQ6rv0VzIQgRp6tLVLWhy6AKDNvLjFSsmXZ1Wl08
Y/RlOHXlzLuQMRE6sR1wOdRxc9TsrNWTGiBK65cvSWOy03JeBkQQ8pesqltiyxI9
U21kkgiXtTSKNGfKK8pO27D81YANhRqPK7iTp6kuFiY2WtOg90KTMNlIT+Ff85Y2
b1rHj6Z0SrCkJujhWk3IBPic/wJgz01LEc/OAdUPlby90RJZcIBhSlWhT7mXnXIO
c0HWlNQrns2s3CTyYwZSiSlYe9ApeLwhjDo8NhbFuCAy61l6O5UsR4AfZxx/rGKv
2wFb1/RN/P4gNe6vmxZAPjR0AQcwD3tc2McimOLr/22kmPz8IH3I0X7WoSFr0Biz
E91G7bb0hOb/cA==
=knv7
-----END PGP PUBLIC KEY BLOCK-----
AWS_CLI_PUBLIC_KEY
chmod 0600 aws-cli-public-key.asc
export GNUPGHOME="$work/gnupg"
install -d -m 0700 "$GNUPGHOME"
gpg --batch --import aws-cli-public-key.asc
key_fingerprint="$(gpg --batch --with-colons --fingerprint A6310ACC4672475C | awk -F: '$1 == "fpr" {print $10; exit}')"
[[ "$key_fingerprint" == "FB5DB77FD5C118B80511ADA8A6310ACC4672475C" ]]
aws_archive="awscli-exe-linux-x86_64-${AWS_CLI_VERSION}.zip"
curl --fail --silent --show-error --location \
  "https://awscli.amazonaws.com/${aws_archive}" --output awscliv2.zip
curl --fail --silent --show-error --location \
  "https://awscli.amazonaws.com/${aws_archive}.sig" --output awscliv2.zip.sig
gpg --batch --status-fd 1 --verify awscliv2.zip.sig awscliv2.zip 2>/dev/null |
  grep -F "[GNUPG:] VALIDSIG FB5DB77FD5C118B80511ADA8A6310ACC4672475C" >/dev/null
unzip -q awscliv2.zip
./aws/install --update
/usr/local/bin/aws --version | grep -F "aws-cli/${AWS_CLI_VERSION} "
unset GNUPGHOME
rm -rf "$work/gnupg"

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
# Cloudflare release tags are unprefixed (for example, 2026.12.0).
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
rpm -q --qf '%{VERSION}-%{RELEASE}\\n' docker | grep -Fx "$DOCKER_PACKAGE_VERSION"
rpm -q --qf '%{VERSION}-%{RELEASE}\\n' gnupg2 | grep -Fx '2.3.7-1.amzn2023.0.9'
systemctl is-enabled docker
systemctl is-active docker
systemctl is-enabled amazon-ssm-agent
systemctl is-active amazon-ssm-agent
docker --version
docker info --format '{{.ServerVersion}}' | grep -Fx "${DOCKER_PACKAGE_VERSION%%-*}"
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
