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
- Exact Docker package version available in the source AMI's AL2023 repository.
- Exact AWS CLI v2 version and official SHA-256 of the x86_64 installer ZIP.
- Exact GitHub CLI version and official SHA-256 of the Linux amd64 archive.
- Exact cloudflared version and official SHA-256 of the Linux amd64 binary.

The build script verifies all three downloaded release artifact hashes before installation, installs the exact Docker package version from the pinned AL2023 repository release snapshot, applies bounded local Docker log defaults, checks the source OS/architecture, enables Docker and SSM Agent, confirms cloudflared supports `--token-file`, and confirms the installed GitHub CLI supports offline attestation verification with a custom trust root. It does not retrieve a tunnel token or any production secret. It removes shell history before the AMI is captured; Packer handles its temporary communicator key lifecycle after the provisioner exits.

## Build procedure

Run from a controlled Packer runner that can reach the private build subnet. The Amazon plugin is pinned to the exact version `1.3.9` in `mts-host.pkr.hcl`. Packer does not generate a Terraform-style `.packer.lock.hcl`; CI runs `packer init .` and `packer plugins required .` to verify the installed plugin against that exact constraint. Validate and build with a protected variable file stored outside the repository:

```bash
cd infra/aws/mts-production-artifacts/packer
packer fmt -check .
packer validate -var-file="$MTS_AMI_VARS_FILE" mts-host.pkr.hcl
packer build -var-file="$MTS_AMI_VARS_FILE" mts-host.pkr.hcl
```

The variable file must supply `source_ami_id`, `build_subnet_id`, `build_security_group_id`, `al2023_release_version`, `docker_package_version`, `aws_cli_version`, `aws_cli_sha256`, `gh_version`, `gh_sha256`, `cloudflared_version` and `cloudflared_sha256`. It contains no secrets. Do not commit it if it contains internal infrastructure identifiers.

Packer writes `mts-host-ami-manifest.json` with the resulting AMI ID and the exact source/tool versions. Review and retain this manifest as build evidence. Copy the exact resulting AMI ID into the protected deployment parameter `MtsHostAmiId` only after the image has been accepted.

## Release gate

Building an AMI is a separate cost-bearing action and has not been authorized or executed by this code change. Do not run Packer, create a builder instance, register an AMI, or deploy the CloudFormation stack until the user explicitly approves the build spend and provides the controlled build runner/network inputs. The production host remains in the existing dedicated MTS production VPC and receives no public IP.
