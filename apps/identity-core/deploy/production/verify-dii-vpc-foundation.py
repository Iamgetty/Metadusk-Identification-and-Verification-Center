#!/usr/bin/env python3
"""Read-only verifier for the dedicated Metadusk DII production VPC.

Describe-only: never creates, updates, or deletes AWS resources and never reads secrets.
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
    temporary_nat = config.get("temporary_nat")
    findings: list[str] = []

    vpc = one(ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"], "VPC")
    if vpc.get("CidrBlock") != expected_cidr or vpc.get("State") != "available":
        fail("VPC CIDR or state does not match the approved configuration")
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
    expected_count = len(expected_subnets) + (1 if temporary_nat else 0)
    if len(subnets) != expected_count:
        fail(f"Expected {expected_count} configured subnets; found {len(subnets)}")
    by_id = {s["SubnetId"]: s for s in subnets}
    zones: set[str] = set()
    for expected in expected_subnets:
        subnet = by_id.get(expected["subnet_id"])
        if not subnet:
            fail(f"Missing private subnet {expected['subnet_id']}")
        if subnet.get("CidrBlock") != expected["ipv4_cidr"]:
            fail(f"IPv4 CIDR mismatch for subnet {expected['subnet_id']}")
        if subnet.get("AvailabilityZone") != expected["availability_zone"]:
            fail(f"AZ mismatch for subnet {expected['subnet_id']}")
        if subnet.get("MapPublicIpOnLaunch") is not False:
            fail(f"Public IPv4 auto-assignment enabled on {expected['subnet_id']}")
        active_blocks = [
            a.get("Ipv6CidrBlock")
            for a in subnet.get("Ipv6CidrBlockAssociationSet", [])
            if a.get("Ipv6CidrBlockState", {}).get("State") == "associated"
        ]
        if expected["ipv6_cidr"] not in active_blocks:
            fail(f"Expected IPv6 subnet CIDR not associated: {expected['subnet_id']}")
        zones.add(subnet["AvailabilityZone"])
    if len(zones) != len(expected_subnets):
        fail("Private subnets are not distributed across distinct AZs")
    findings.append("Private subnet count, AZ spread and addressing: PASS")

    if temporary_nat:
        public_subnet = one(
            [by_id.get(temporary_nat["public_subnet_id"])]
            if by_id.get(temporary_nat["public_subnet_id"]) else [],
            "temporary NAT public subnet",
        )
        if public_subnet.get("CidrBlock") != temporary_nat["public_subnet_cidr"]:
            fail("Temporary NAT public subnet CIDR mismatch")
        if public_subnet.get("AvailabilityZone") != temporary_nat["public_subnet_az"]:
            fail("Temporary NAT public subnet AZ mismatch")
        if public_subnet.get("MapPublicIpOnLaunch") is not False:
            fail("NAT public subnet must not auto-assign public IPs")
        findings.append("Dedicated NAT public subnet: PASS")

    egress_only = ec2.describe_egress_only_internet_gateways(
        EgressOnlyInternetGatewayIds=[egress_only_id]
    )["EgressOnlyInternetGateways"]
    gateway = one(egress_only, "egress-only internet gateway")
    if not any(
        a.get("VpcId") == vpc_id and a.get("State") == "attached"
        for a in gateway.get("Attachments", [])
    ):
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
        rt = one(matches, f"private route table for {expected['subnet_id']}")
        routes = rt.get("Routes", [])
        if not any(
            r.get("DestinationCidrBlock") == expected_cidr
            and r.get("GatewayId") == "local" for r in routes
        ):
            fail(f"Missing local IPv4 route for {expected['subnet_id']}")
        if not any(
            r.get("DestinationIpv6CidrBlock") == expected_ipv6
            and r.get("GatewayId") == "local" for r in routes
        ):
            fail(f"Missing local IPv6 route for {expected['subnet_id']}")
        if not any(
            r.get("DestinationIpv6CidrBlock") == "::/0"
            and r.get("EgressOnlyInternetGatewayId") == egress_only_id
            for r in routes
        ):
            fail(f"Missing IPv6 egress-only default route for {expected['subnet_id']}")
        ipv4_defaults = [r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
        if temporary_nat:
            if len(ipv4_defaults) != 1 or ipv4_defaults[0].get("NatGatewayId") != temporary_nat["nat_gateway_id"]:
                fail(f"Private subnet {expected['subnet_id']} must route IPv4 only through the declared temporary NAT")
        elif ipv4_defaults:
            fail(f"Unexpected IPv4 default route in {expected['subnet_id']}")
        for route in routes:
            if str(route.get("GatewayId") or "").startswith("igw-"):
                fail(f"Unexpected direct Internet Gateway route in private subnet {expected['subnet_id']}")
            if route.get("VpcPeeringConnectionId"):
                fail(f"Unexpected VPC peering route in private subnet {expected['subnet_id']}")
            if route.get("NatGatewayId") and not temporary_nat:
                fail(f"Unexpected NAT route in {expected['subnet_id']}")
    findings.append("Private routes: local IPv4/IPv6, IPv6 egress-only and approved IPv4 NAT path: PASS")

    if temporary_nat:
        igw = one(
            ec2.describe_internet_gateways(
                InternetGatewayIds=[temporary_nat["internet_gateway_id"]]
            )["InternetGateways"],
            "temporary NAT internet gateway",
        )
        if not any(
            a.get("VpcId") == vpc_id and a.get("State") == "available"
            for a in igw.get("Attachments", [])
        ):
            fail("Temporary NAT Internet Gateway is not attached to the DII VPC")
        public_rt = one(
            ec2.describe_route_tables(
                RouteTableIds=[temporary_nat["public_route_table_id"]]
            )["RouteTables"],
            "NAT public route table",
        )
        if not any(
            a.get("SubnetId") == temporary_nat["public_subnet_id"]
            for a in public_rt.get("Associations", [])
        ):
            fail("NAT public route table is not associated with the NAT subnet")
        if not any(
            r.get("DestinationCidrBlock") == "0.0.0.0/0"
            and r.get("GatewayId") == temporary_nat["internet_gateway_id"]
            for r in public_rt.get("Routes", [])
        ):
            fail("NAT public route table lacks the Internet Gateway default route")
        nat = one(
            ec2.describe_nat_gateways(
                NatGatewayIds=[temporary_nat["nat_gateway_id"]]
            )["NatGateways"],
            "temporary NAT Gateway",
        )
        if nat.get("State") != "available" or nat.get("SubnetId") != temporary_nat["public_subnet_id"]:
            fail("Temporary NAT Gateway is not available in its declared public subnet")
        findings.append("Temporary NAT, public route and IGW attachment: PASS")

    sg = one(ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"], "base DII security group")
    if sg.get("VpcId") != vpc_id or sg.get("IpPermissions"):
        fail("Base DII security group must belong to the VPC and have no inbound rules")
    expected_egress = {
        (protocol, 7844, 7844, cidr)
        for protocol in ("tcp", "udp") for cidr in cloudflare_ranges
    }
    actual_egress: set[tuple[str, int, int, str]] = set()
    for permission in sg.get("IpPermissionsEgress", []):
        for item in permission.get("Ipv6Ranges", []):
            actual_egress.add((
                permission.get("IpProtocol"), permission.get("FromPort"),
                permission.get("ToPort"), item.get("CidrIpv6"),
            ))
        if permission.get("IpRanges") or permission.get("PrefixListIds") or permission.get("UserIdGroupPairs"):
            fail("Base DII security group contains non-IPv6 or referenced egress rules")
    if actual_egress != expected_egress:
        fail("Base DII security-group egress differs from the Cloudflare IPv6 TCP/UDP 7844 allowlist")
    findings.append("Base DII security group: no ingress; exact Cloudflare IPv6 egress: PASS")

    if temporary_nat:
        temp_sg_id = temporary_nat["temporary_egress_security_group_id"]
        temp_sg = one(ec2.describe_security_groups(GroupIds=[temp_sg_id])["SecurityGroups"], "temporary NAT egress security group")
        if temp_sg.get("VpcId") != vpc_id or temp_sg.get("IpPermissions"):
            fail("Temporary NAT security group must belong to the DII VPC and have no ingress")
        expected_temp = {
            (temporary_nat["temporary_egress_protocol"], temporary_nat["temporary_egress_port"],
             temporary_nat["temporary_egress_port"], temporary_nat["temporary_egress_cidr"])
        }
        actual_temp = set()
        for permission in temp_sg.get("IpPermissionsEgress", []):
            for item in permission.get("IpRanges", []):
                actual_temp.add((
                    permission.get("IpProtocol"), permission.get("FromPort"),
                    permission.get("ToPort"), item.get("CidrIp"),
                ))
            if permission.get("Ipv6Ranges") or permission.get("PrefixListIds") or permission.get("UserIdGroupPairs"):
                fail("Temporary NAT security group contains unexpected egress targets")
        if actual_temp != expected_temp:
            fail("Temporary NAT security group must allow only the configured HTTPS IPv4 egress")
        findings.append("Temporary NAT security group: no ingress; HTTPS-only IPv4 egress: PASS")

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
    except Exception as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
