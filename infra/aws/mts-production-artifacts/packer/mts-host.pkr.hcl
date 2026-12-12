packer {
  required_plugins {
    amazon = {
      source  = "github.com/hashicorp/amazon"
      version = ">= 1.3.0, < 2.0.0"
    }
  }
}

variable "aws_region" {
  type    = string
  default = "eu-north-1"
}

variable "source_ami_id" {
  type        = string
  description = "Exact pinned AL2023 x86_64 source AMI ID. Never use a moving SSM alias."
  validation {
    condition     = can(regex("^ami-[0-9a-f]{8,17}$", var.source_ami_id))
    error_message = "Source AMI ID must be an exact EC2 AMI ID."
  }
}

variable "build_subnet_id" {
  type        = string
  description = "Temporary image-build subnet with controlled outbound access; not an MTS production subnet."
  validation {
    condition     = can(regex("^subnet-[0-9a-f]{8,17}$", var.build_subnet_id))
    error_message = "Build subnet ID must be an exact subnet ID."
  }
}

variable "build_security_group_id" {
  type        = string
  description = "Temporary image-builder security group allowing only the required Packer management path."
  validation {
    condition     = can(regex("^sg-[0-9a-f]{8,17}$", var.build_security_group_id))
    error_message = "Build security group ID must be an exact security group ID."
  }
}

variable "al2023_release_version" {
  type        = string
  description = "Exact AL2023 repository release snapshot, e.g. 2023.9.YYYYMMDD."
  validation {
    condition     = can(regex("^2023\\.[0-9]+\\.[0-9]{8}$", var.al2023_release_version))
    error_message = "AL2023 release version must be an exact repository release snapshot."
  }
}

variable "docker_package_version" {
  type        = string
  description = "Exact Docker package version available in the pinned AL2023 repository snapshot."
}

variable "aws_cli_version" {
  type        = string
  description = "Pinned AWS CLI v2 release version."
}

variable "aws_cli_sha256" {
  type        = string
  description = "Official SHA-256 for awscli-exe-linux-x86_64.zip."
  validation {
    condition     = can(regex("^[a-f0-9]{64}$", var.aws_cli_sha256))
    error_message = "AWS CLI SHA-256 must contain exactly 64 lowercase hexadecimal characters."
  }
}

variable "gh_version" {
  type        = string
  description = "Pinned GitHub CLI release version, without v prefix."
}

variable "gh_sha256" {
  type        = string
  description = "Official SHA-256 for the Linux amd64 GitHub CLI archive."
  validation {
    condition     = can(regex("^[a-f0-9]{64}$", var.gh_sha256))
    error_message = "GitHub CLI SHA-256 must contain exactly 64 lowercase hexadecimal characters."
  }
}

variable "cloudflared_version" {
  type        = string
  description = "Pinned cloudflared release version, with or without v prefix."
}

variable "cloudflared_sha256" {
  type        = string
  description = "Official SHA-256 for the cloudflared-linux-amd64 binary."
  validation {
    condition     = can(regex("^[a-f0-9]{64}$", var.cloudflared_sha256))
    error_message = "Cloudflared SHA-256 must contain exactly 64 lowercase hexadecimal characters."
  }
}

locals {
  image_name = "metadusk-mts-host-${formatdate("YYYYMMDD-hhmmss", timestamp())}"
}

source "amazon-ebs" "mts_host" {
  region        = var.aws_region
  source_ami    = var.source_ami_id
  instance_type = "t3.small"
  ssh_username  = "ec2-user"

  subnet_id                   = var.build_subnet_id
  security_group_id           = var.build_security_group_id
  associate_public_ip_address = false
  ssh_interface               = "private_ip"
  ssh_timeout                 = "10m"

  ami_name        = local.image_name
  ami_description = "Pinned, hardened Metadusk MTS production host base; no customer data or secrets."
  encrypt_boot    = true

  launch_block_device_mappings {
    device_name           = "/dev/xvda"
    volume_size           = 20
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  run_tags = {
    Project     = "Metadusk Identity"
    Workload    = "MTS-AMI-Build"
    Environment = "build"
    ManagedBy   = "Packer"
  }

  tags = {
    Name        = local.image_name
    Project     = "Metadusk Identity"
    Workload    = "MTS-Production-Host-AMI"
    Environment = "production"
    DataClass   = "golden-image"
  }
}

build {
  name    = "metadusk-mts-host"
  sources = ["source.amazon-ebs.mts_host"]

  provisioner "shell" {
    script = "install-mts-host-runtime.sh"
    environment_vars = [
      "AL2023_RELEASE_VERSION=${var.al2023_release_version}",
      "DOCKER_PACKAGE_VERSION=${var.docker_package_version}",
      "AWS_CLI_VERSION=${var.aws_cli_version}",
      "AWS_CLI_SHA256=${var.aws_cli_sha256}",
      "GH_VERSION=${var.gh_version}",
      "GH_SHA256=${var.gh_sha256}",
      "CLOUDFLARED_VERSION=${var.cloudflared_version}",
      "CLOUDFLARED_SHA256=${var.cloudflared_sha256}",
    ]
  }

  post-processor "manifest" {
    output     = "mts-host-ami-manifest.json"
    strip_path = true
    custom_data = {
      source_ami_id       = var.source_ami_id
      docker_package      = var.docker_package_version
      aws_cli_version     = var.aws_cli_version
      gh_version          = var.gh_version
      cloudflared_version = var.cloudflared_version
    }
  }
}
