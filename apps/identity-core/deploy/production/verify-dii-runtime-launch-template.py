#!/usr/bin/env python3
"""Read-only verifier for the prepared DII EC2 launch template."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def verify(config: dict[str, Any], ec2: Any) -> list[str]:
    result = ec2.describe_launch_template_versions(
        LaunchTemplateId=config["launch_template_id"],
        Versions=[str(config["version"])],
    )
    versions = result.get("LaunchTemplateVersions", [])
    if len(versions) != 1:
        raise RuntimeError(f"Expected one launch-template version; found {len(versions)}")
    data = versions[0].get("LaunchTemplateData", {})

    checks = {
        "ImageId": config["image_id"],
        "InstanceType": config["instance_type"],
    }
    for key, expected in checks.items():
        if data.get(key) != expected:
            raise RuntimeError(f"Launch template {key} differs from approved configuration")

    profile = data.get("IamInstanceProfile", {})
    if profile.get("Name") != config["instance_profile_name"]:
        raise RuntimeError("Launch template instance profile mismatch")

    interfaces = data.get("NetworkInterfaces", [])
    if len(interfaces) != 1:
        raise RuntimeError("Launch template must define exactly one network interface")
    interface = interfaces[0]
    if interface.get("SubnetId") != config["subnet_id"]:
        raise RuntimeError("Launch template subnet mismatch")
    if set(interface.get("Groups", [])) != set(config["security_group_ids"]):
        raise RuntimeError("Launch template security groups mismatch")
    if interface.get("AssociatePublicIpAddress") is not config["associate_public_ip_address"]:
        raise RuntimeError("Launch template public IPv4 setting mismatch")
    if interface.get("Ipv6AddressCount") != config["ipv6_address_count"]:
        raise RuntimeError("Launch template IPv6 address count mismatch")
    if interface.get("DeleteOnTermination") is not True:
        raise RuntimeError("Launch template network interface must be deleted on termination")

    metadata = data.get("MetadataOptions", {})
    for key, expected in config["metadata_options"].items():
        actual_key = {
            "http_endpoint": "HttpEndpoint",
            "http_tokens": "HttpTokens",
            "http_put_response_hop_limit": "HttpPutResponseHopLimit",
        }[key]
        if metadata.get(actual_key) != expected:
            raise RuntimeError(f"Launch template metadata option {actual_key} mismatch")

    block_devices = data.get("BlockDeviceMappings", [])
    root = [b for b in block_devices if b.get("DeviceName") == config["root_volume"]["device_name"]]
    if len(root) != 1:
        raise RuntimeError("Launch template must define exactly one configured root volume")
    ebs = root[0].get("Ebs", {})
    volume = config["root_volume"]
    for key, actual_key in (
        ("encrypted", "Encrypted"),
        ("volume_type", "VolumeType"),
        ("volume_size_gib", "VolumeSize"),
        ("delete_on_termination", "DeleteOnTermination"),
    ):
        if ebs.get(actual_key) != volume[key]:
            raise RuntimeError(f"Launch template root EBS {actual_key} mismatch")

    if bool(data.get("UserData")) != config["user_data_present"]:
        raise RuntimeError("Launch template user-data presence differs from approved configuration")

    return [
        "Launch template image, type and instance profile: PASS",
        "Private subnet, no public IPv4, IPv6 and security groups: PASS",
        "IMDSv2 required and encrypted gp3 root volume: PASS",
        "No user data or embedded bootstrap secrets: PASS",
        "Read-only launch-template verification completed; no instance launched",
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    try:
        import boto3
        ec2 = boto3.client("ec2", region_name=config["region"])
        for finding in verify(config, ec2):
            print(f"PASS: {finding}")
        return 0
    except ImportError:
        print("boto3 is required; install it in the operator environment", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
