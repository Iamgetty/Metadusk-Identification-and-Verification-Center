# MTS host AMI build

This Packer definition produces the immutable x86_64 Amazon Linux 2023 host AMI consumed by `MtsHostAmiId` in the MTS production CloudFormation template.

## Security and network boundary

- The Packer builder is temporary build infrastructure, not the MTS production host.
- Use a dedicated build subnet outside `vpc-001e54d388e980760`. Do not build inside the MTS production VPC.
- The builder has no public IPv4 address and communicates with the Packer runner over its private address. The runner must have private network reachability to the build subnet.
- The build subnet needs controlled outbound access to the official AWS CLI, GitHub CLI and Cloudflare release artifact endpoints, plus the pinned AL2023 package repository.
- The build security group must allow SSH/22 only from the dedicated runner's security group or fixed private runner address. Do not open SSH to the internet.
- The builder profile is intentionally omitted; do not attach production roles, read production secrets or reuse the MTS production instance profile.
- Temporary EC2 and EBS build resources, AMI snapshots and retained AMIs incur charges when the build is actually run. No build has been run by this change.

## Immutable inputs

All values below are required at build time. Do not substitute moving aliases, `latest`, floating package versions or unverified checksums.

- Exact AL2023 x86_64 source AMI ID.
- Exact build subnet and runner-restricted build security group.
- Exact Docker package version available in the pinned AL2023 repository snapshot.
- Exact AWS CLI v2 version and vendor-published detached PGP signature for the versioned x86_64 installer ZIP, verified against the pinned AWS CLI Team primary-key fingerprint.
- Exact GitHub CLI version and official SHA-256 of the Linux amd64 archive.
- Exact cloudflared version and official SHA-256 of the Linux amd64 binary.

The build script verifies the AWS CLI ZIP's detached PGP signature against the embedded AWS CLI Team public key and exact primary-key fingerprint, verifies the GitHub CLI and cloudflared SHA-256 digests, installs the exact Docker package version from the pinned AL2023 repository release snapshot, applies bounded local Docker log defaults, checks the source OS/architecture, enables Docker and SSM Agent, confirms cloudflared supports `--token-file`, and confirms the installed GitHub CLI supports offline attestation verification with a custom trust root. It does not retrieve a tunnel token or any production secret. It removes shell history before the AMI is captured; Packer handles its temporary communicator key lifecycle after the provisioner exits.

## Verified upstream release evidence (2026-12-12)

The following Linux amd64 release assets were checked against the official GitHub Releases API asset metadata. GitHub reports an immutable `digest` field using the `sha256:` prefix. AWS CLI v2 is verified through its vendor-published detached signature rather than an unpublished SHA-256.

| Tool | Version | Exact asset | SHA-256 |
|---|---:|---|---|
| GitHub CLI | `2.107.0` | `gh_2.107.0_linux_amd64.tar.gz` | `3ff57ee1d323cf8ccb836f8fa4e59b9490aec0ebf596478e90f2ddd796bbb270` |
| cloudflared | `2026.12.0` | `cloudflared-linux-amd64` | `55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef` |
| AWS CLI | `2.43.7` | `awscli-exe-linux-x86_64-2.43.7.zip` + `.sig` | AWS PGP signature; primary fingerprint `FB5DB77FD5C118B80511ADA8A6310ACC4672475C` |

Upstream records: [GitHub CLI v2.107.0 release](https://github.com/cli/cli/releases/tag/v2.107.0) and [cloudflared 2026.12.0 release](https://github.com/cloudflare/cloudflared/releases/tag/2026.12.0). The GitHub CLI release is marked immutable by GitHub; the cloudflared release is not marked immutable, so retain the digest check and re-verify before any build.

**Pinned build inputs now identified:** AWS CLI `2.43.7` is the latest version in the official AWS CLI changelog as of 2026-12-12; its versioned installer is verified with AWS's detached PGP signature and embedded primary-key fingerprint `FB5DB77FD5C118B80511ADA8A6310ACC4672475C`. Docker is pinned to `25.0.16-1.amzn2023.0.5`, listed in AWS's official AL2023 package inventory for release `2023.12.20261021`; the newer `2023.12.20261211` release notes do not list Docker among its core updated packages. The Packer build's exact-snapshot `dnf` install remains the definitive compatibility check and must fail closed if that package is unavailable. Do not substitute another version silently. The exact AL2023 source AMI and private builder subnet/security-group/runner path remain approval and infrastructure prerequisites.

## Build procedure

Run from a controlled Packer runner that can reach the private build subnet. The Amazon plugin is pinned to the exact version `1.3.9` in `mts-host.pkr.hcl`. Packer does not generate a Terraform-style `.packer.lock.hcl`; CI runs `packer init .` and `packer plugins required .` to verify the installed plugin against that exact constraint. Validate and build with a protected variable file stored outside the repository:

```bash
cd infra/aws/mts-production-artifacts/packer
packer fmt -check .
packer validate -var-file="$MTS_AMI_VARS_FILE" mts-host.pkr.hcl
packer build -var-file="$MTS_AMI_VARS_FILE" mts-host.pkr.hcl
```

The variable file must supply `source_ami_id`, `build_subnet_id`, `build_security_group_id`, `al2023_release_version`, `docker_package_version`, `aws_cli_version`, `gh_version`, `gh_sha256`, `cloudflared_version` and `cloudflared_sha256`. It contains no secrets. Do not commit it if it contains internal infrastructure identifiers.

Packer writes `mts-host-ami-manifest.json` with the resulting AMI ID and the exact source/tool versions. Review and retain this manifest as build evidence. Copy the exact resulting AMI ID into the protected deployment parameter `MtsHostAmiId` only after the image has been accepted.

## Release gate

Building an AMI is a separate cost-bearing action and has not been authorized or executed by this code change. Do not run Packer, create a builder instance, register an AMI, or deploy the CloudFormation stack until the user explicitly approves the build spend and provides the controlled build runner/network inputs. The production host remains in the existing dedicated MTS production VPC and receives no public IP.
