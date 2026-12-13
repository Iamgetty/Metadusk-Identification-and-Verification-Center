#!/usr/bin/env python3
"""Read-only verifier for the dedicated Metadusk DII production VPC foundation.

This script performs Describe* calls only. It never creates, updates, or deletes
AWS resources and never reads Secrets Manager values.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def fail(message: str) -> None:
    raise RuntimeError(message)


def one(items: list[dict[str, Any]], label: str) -> dict[str, Any]:
    if len(items) != 1:
        fail(f"Expected exactly one {label}; found {len(items)}")
    return items[0]


def verify(config: dict[str, Any], ec2: Any) -> list[str]:
    region = config["region"]
    vpc_id = config["vpc_id"]
    expected_cidr = config["ipv4_cidr"]
    expected_ipv6 = config["ipv6_cidr"]
    egress_only_id = config["egress_only_igw_id"]
    expected_subnets = config["subnets"]
    sg_id = config["security_group_id"]
    cloudflare_ranges = set(config["cloudflare_ipv6_ranges"])
    findings: list[str] = []

    vpc = one(ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"], "VPC")
    if vpc.get("CidrBlock") != expected_cidr:
        fail(f"VPC IPv4 CIDR mismatch: {vpc.get('CidrBlock')}")
    if vpc.get("State") != "available":
        fail(f"VPC state is not available: {vpc.get('State')}")
    ipv6 = [
        a.get("Ipv6CidrBlock")
        for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
        if a.get("Ipv6CidrBlockState", {}).get("State") == "associated"
    ]
    if expected_ipv6 not in ipv6:
        fail("Expected IPv6 CIDR is not actively associated with the VPC")
    findings.append("VPC address space and state: PASS")

    subnets = ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["Subnets"]
    if len(subnets) != len(expected_subnets):
        fail(f"Expected {len(expected_subnets)} subnets; found {len(subnets)}")
    by_id = {s["SubnetId"]: s for s in subnets}
    zones: set[str] = set()
    for expected in expected_subnets:
        subnet = by_id.get(expected["subnet_id"])
        if not subnet:
            fail(f"Missing expected subnet {expected['subnet_id']}")
        if subnet.get("CidrBlock") != expected["ipv4_cidr"]:
            fail(f"IPv4 CIDR mismatch for subnet {expected['subnet_id']}")
        if subnet.get("AvailabilityZone") != expected["availability_zone"]:
            fail(f"AZ mismatch for subnet {expected['subnet_id']}")
        if subnet.get("MapPublicIpOnLaunch") is not False:
            fail(f"Public IPv4 auto-assignment enabled on {expected['subnet_id']}")
        associated_ipv6 = subnet.get("Ipv6CidrBlockAssociationSet", [])
        active_blocks = [
            a.get("Ipv6CidrBlock")
            for a in associated_ipv6
            if a.get("Ipv6CidrBlockState", {}).get("State") == "associated"
        ]
        if expected["ipv6_cidr"] not in active_blocks:
            fail(f"Expected IPv6 subnet CIDR not associated: {expected['subnet_id']}")
        zones.add(subnet["AvailabilityZone"])
    if len(zones) != len(expected_subnets):
        fail("Private subnets are not distributed across distinct AZs")
    findings.append("Private subnet count, AZ spread and addressing: PASS")

    egress_only = ec2.describe_egress_only_internet_gateways(
        EgressOnlyInternetGatewayIds=[egress_only_id]
    )["EgressOnlyInternetGateways"]
    gateway = one(egress_only, "egress-only internet gateway")
    attached = [
        a for a in gateway.get("Attachments", [])
        if a.get("VpcId") == vpc_id and a.get("State") == "attached"
    ]
    if not attached:
        fail("Egress-only internet gateway is not attached to the DII VPC")

    route_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["RouteTables"]
    for expected in expected_subnets:
        matches = [
            rt for rt in route_tables
            if any(
                a.get("SubnetId") == expected["subnet_id"]
                and a.get("Main") is not True
                for a in rt.get("Associations", [])
            )
        ]
        rt = one(matches, f"explicit route table for {expected['subnet_id']}")
        routes = rt.get("Routes", [])
        if not any(
            r.get("DestinationCidrBlock") == expected_cidr
            and r.get("GatewayId") == "local"
            for r in routes
        ):
            fail(f"Missing local IPv4 route for {expected['subnet_id']}")
        if not any(
            r.get("DestinationIpv6CidrBlock") == expected_ipv6
            and r.get("GatewayId") == "local"
            for r in routes
        ):
            fail(f"Missing local IPv6 route for {expected['subnet_id']}")
        if not any(
            r.get("DestinationIpv6CidrBlock") == "::/0"
            and r.get("EgressOnlyInternetGatewayId") == egress_only_id
            for r in routes
        ):
            fail(f"Missing IPv6 egress-only default route for {expected['subnet_id']}")
        for route in routes:
            if route.get("DestinationCidrBlock") == "0.0.0.0/0":
                fail(f"Unexpected IPv4 default route in {expected['subnet_id']}")
            if str(route.get("GatewayId") or "").startswith("igw-"):
                fail(f"Unexpected Internet Gateway route in {expected['subnet_id']}")
            if route.get("NatGatewayId"):
                fail(f"Unexpected NAT route in {expected['subnet_id']}")
            if route.get("VpcPeeringConnectionId"):
                fail(f"Unexpected VPC peering route in {expected['subnet_id']}")
    findings.append("Per-subnet routes: private IPv4, local IPv6 and egress-only IPv6: PASS")

    sg = one(ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"], "DII security group")
    if sg.get("VpcId") != vpc_id:
        fail("DII security group belongs to a different VPC")
    if sg.get("IpPermissions"):
        fail("DII security group has inbound rules; expected deny-by-default ingress")
    expected_egress = {
        ("tcp", 7844, 7844, cidr) for cidr in cloudflare_ranges
    } | {
        ("udp", 7844, 7844, cidr) for cidr in cloudflare_ranges
    }
    actual_egress: set[tuple[str, int, int, str]] = set()
    for permission in sg.get("IpPermissionsEgress", []):
        protocol = permission.get("IpProtocol")
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")
        for item in permission.get("Ipv6Ranges", []):
            actual_egress.add((protocol, from_port, to_port, item.get("CidrIpv6")))
        if permission.get("IpRanges") or permission.get("PrefixListIds") or permission.get("UserIdGroupPairs"):
            fail("DII security group contains non-IPv6 or referenced egress rules")
    if actual_egress != expected_egress:
        fail("DII security-group egress differs from the approved Cloudflare IPv6-only TCP/UDP 7844 rules")
    findings.append("DII security group: no ingress; exact Cloudflare IPv6 tunnel egress: PASS")

    findings.append(f"Read-only verification completed in {region}; no AWS resources changed")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    try:
        import boto3
    except ImportError:
        print("boto3 is required; install it in the operator environment", file=sys.stderr)
        return 2
    try:
        ec2 = boto3.client("ec2", region_name=config["region"])
        for finding in verify(config, ec2):
            print(f"PASS: {finding}")
        return 0
    except Exception as exc:  # fail closed; avoid dumping SDK request context
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
