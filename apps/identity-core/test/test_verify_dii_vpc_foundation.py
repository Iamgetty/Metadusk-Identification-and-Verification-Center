import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "production" / "verify-dii-vpc-foundation.py"
SPEC = importlib.util.spec_from_file_location("verify_dii_vpc_foundation", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


CONFIG = {
    "region": "eu-north-1",
    "vpc_id": "vpc-dii",
    "ipv4_cidr": "10.82.0.0/16",
    "ipv6_cidr": "2a05:d016:990:7d00::/56",
    "egress_only_igw_id": "eigw-dii",
    "subnets": [
        {
            "subnet_id": "subnet-a",
            "availability_zone": "eu-north-1a",
            "ipv4_cidr": "10.82.0.0/20",
            "ipv6_cidr": "2a05:d016:990:7d00::/64",
        },
        {
            "subnet_id": "subnet-b",
            "availability_zone": "eu-north-1b",
            "ipv4_cidr": "10.82.16.0/20",
            "ipv6_cidr": "2a05:d016:990:7d01::/64",
        },
    ],
    "security_group_id": "sg-dii",
    "cloudflare_ipv6_ranges": ["2606:4700:a0::/124", "2606:4700:a8::/124"],
}


class FakeEC2:
    def __init__(self):
        self.vpc = {
            "VpcId": "vpc-dii",
            "State": "available",
            "CidrBlock": "10.82.0.0/16",
            "Ipv6CidrBlockAssociationSet": [{
                "Ipv6CidrBlock": "2a05:d016:990:7d00::/56",
                "Ipv6CidrBlockState": {"State": "associated"},
            }],
        }
        self.subnets = [
            {
                "SubnetId": "subnet-a", "VpcId": "vpc-dii",
                "AvailabilityZone": "eu-north-1a", "CidrBlock": "10.82.0.0/20",
                "MapPublicIpOnLaunch": False,
                "Ipv6CidrBlockAssociationSet": [{
                    "Ipv6CidrBlock": "2a05:d016:990:7d00::/64",
                    "Ipv6CidrBlockState": {"State": "associated"},
                }],
            },
            {
                "SubnetId": "subnet-b", "VpcId": "vpc-dii",
                "AvailabilityZone": "eu-north-1b", "CidrBlock": "10.82.16.0/20",
                "MapPublicIpOnLaunch": False,
                "Ipv6CidrBlockAssociationSet": [{
                    "Ipv6CidrBlock": "2a05:d016:990:7d01::/64",
                    "Ipv6CidrBlockState": {"State": "associated"},
                }],
            },
        ]
        self.route_tables = []
        for subnet_id in ("subnet-a", "subnet-b"):
            self.route_tables.append({
                "Associations": [{"SubnetId": subnet_id, "Main": False}],
                "Routes": [
                    {"DestinationCidrBlock": "10.82.0.0/16", "GatewayId": "local"},
                    {"DestinationIpv6CidrBlock": "2a05:d016:990:7d00::/56", "GatewayId": "local"},
                    {"DestinationIpv6CidrBlock": "::/0", "EgressOnlyInternetGatewayId": "eigw-dii"},
                ],
            })
        self.security_group = {
            "GroupId": "sg-dii", "VpcId": "vpc-dii", "IpPermissions": [],
            "IpPermissionsEgress": [
                {"IpProtocol": "tcp", "FromPort": 7844, "ToPort": 7844,
                 "Ipv6Ranges": [{"CidrIpv6": cidr} for cidr in CONFIG["cloudflare_ipv6_ranges"]]},
                {"IpProtocol": "udp", "FromPort": 7844, "ToPort": 7844,
                 "Ipv6Ranges": [{"CidrIpv6": cidr} for cidr in CONFIG["cloudflare_ipv6_ranges"]]},
            ],
        }

    def describe_vpcs(self, **kwargs):
        return {"Vpcs": [self.vpc]}

    def describe_subnets(self, **kwargs):
        return {"Subnets": self.subnets}

    def describe_egress_only_internet_gateways(self, **kwargs):
        return {"EgressOnlyInternetGateways": [{
            "EgressOnlyInternetGatewayId": "eigw-dii",
            "Attachments": [{"VpcId": "vpc-dii", "State": "attached"}],
        }]}

    def describe_route_tables(self, **kwargs):
        return {"RouteTables": self.route_tables}

    def describe_security_groups(self, **kwargs):
        return {"SecurityGroups": [self.security_group]}


class FoundationVerifierTests(unittest.TestCase):
    def test_accepts_expected_private_dual_stack_foundation(self):
        findings = MODULE.verify(CONFIG, FakeEC2())
        self.assertEqual(len(findings), 5)

    def test_rejects_inbound_security_group_rule(self):
        ec2 = FakeEC2()
        ec2.security_group["IpPermissions"] = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}]
        with self.assertRaisesRegex(RuntimeError, "inbound rules"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_broad_egress(self):
        ec2 = FakeEC2()
        ec2.security_group["IpPermissionsEgress"].append({
            "IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        })
        with self.assertRaisesRegex(RuntimeError, "non-IPv6 or referenced egress"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_ipv4_default_route(self):
        ec2 = FakeEC2()
        ec2.route_tables[0]["Routes"].append({
            "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-public",
        })
        with self.assertRaisesRegex(RuntimeError, "IPv4 default route"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_missing_egress_only_route(self):
        ec2 = FakeEC2()
        ec2.route_tables[1]["Routes"] = [
            route for route in ec2.route_tables[1]["Routes"]
            if route.get("DestinationIpv6CidrBlock") != "::/0"
        ]
        with self.assertRaisesRegex(RuntimeError, "egress-only default route"):
            MODULE.verify(CONFIG, ec2)


if __name__ == "__main__":
    unittest.main()


class TemporaryNatFakeEC2(FakeEC2):
    def __init__(self):
        super().__init__()
        for table in self.route_tables:
            table["Routes"].append({
                "DestinationCidrBlock": "0.0.0.0/0",
                "NatGatewayId": "nat-dii",
                "State": "active",
            })
        self.public_subnet = {
            "SubnetId": "subnet-nat-public", "VpcId": "vpc-dii",
            "AvailabilityZone": "eu-north-1a", "CidrBlock": "10.82.32.0/24",
            "MapPublicIpOnLaunch": False, "Ipv6CidrBlockAssociationSet": [],
        }
        self.public_route_table = {
            "RouteTableId": "rtb-nat-public",
            "Associations": [{"SubnetId": "subnet-nat-public", "Main": False}],
            "Routes": [
                {"DestinationCidrBlock": "10.82.0.0/16", "GatewayId": "local", "State": "active"},
                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-dii", "State": "active"},
            ],
        }
        self.temp_sg = {
            "GroupId": "sg-nat-egress", "VpcId": "vpc-dii", "IpPermissions": [],
            "IpPermissionsEgress": [{
                "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }

    def describe_subnets(self, **kwargs):
        return {"Subnets": super().describe_subnets(**kwargs)["Subnets"] + [self.public_subnet]}

    def describe_route_tables(self, **kwargs):
        if kwargs.get("RouteTableIds"):
            return {"RouteTables": [self.public_route_table]}
        return {"RouteTables": self.route_tables + [self.public_route_table]}

    def describe_internet_gateways(self, **kwargs):
        return {"InternetGateways": [{
            "InternetGatewayId": "igw-dii",
            "Attachments": [{"VpcId": "vpc-dii", "State": "available"}],
        }]}

    def describe_nat_gateways(self, **kwargs):
        return {"NatGateways": [{
            "NatGatewayId": "nat-dii", "State": "available",
            "SubnetId": "subnet-nat-public",
        }]}

    def describe_security_groups(self, **kwargs):
        ids = kwargs.get("GroupIds", [])
        if "sg-nat-egress" in ids:
            return {"SecurityGroups": [self.temp_sg]}
        return super().describe_security_groups(**kwargs)


TEMP_CONFIG = {
    **CONFIG,
    "temporary_nat": {
        "nat_gateway_id": "nat-dii",
        "internet_gateway_id": "igw-dii",
        "public_subnet_id": "subnet-nat-public",
        "public_subnet_cidr": "10.82.32.0/24",
        "public_subnet_az": "eu-north-1a",
        "public_route_table_id": "rtb-nat-public",
        "temporary_egress_security_group_id": "sg-nat-egress",
        "temporary_egress_protocol": "tcp",
        "temporary_egress_port": 443,
        "temporary_egress_cidr": "0.0.0.0/0",
    },
}


class TemporaryNatVerifierTests(unittest.TestCase):
    def test_accepts_declared_temporary_nat_bridge(self):
        findings = MODULE.verify(TEMP_CONFIG, TemporaryNatFakeEC2())
        self.assertIn("Temporary NAT, public route and IGW attachment: PASS", findings)
        self.assertIn("Temporary NAT security group: no ingress; HTTPS-only IPv4 egress: PASS", findings)

    def test_rejects_nat_security_group_ingress(self):
        ec2 = TemporaryNatFakeEC2()
        ec2.temp_sg["IpPermissions"] = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}]
        with self.assertRaisesRegex(RuntimeError, "no ingress"):
            MODULE.verify(TEMP_CONFIG, ec2)

    def test_rejects_wrong_nat_route(self):
        ec2 = TemporaryNatFakeEC2()
        ec2.route_tables[0]["Routes"] = [
            route for route in ec2.route_tables[0]["Routes"]
            if route.get("DestinationCidrBlock") != "0.0.0.0/0"
        ]
        ec2.route_tables[0]["Routes"].append({
            "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-dii",
        })
        with self.assertRaisesRegex(RuntimeError, "temporary NAT"):
            MODULE.verify(TEMP_CONFIG, ec2)
