import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "production" / "verify-dii-runtime-launch-template.py"
SPEC = importlib.util.spec_from_file_location("verify_dii_runtime_launch_template", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

CONFIG = {
    "region": "eu-north-1",
    "launch_template_id": "lt-dii",
    "version": 1,
    "image_id": "ami-dii",
    "instance_type": "t3.medium",
    "instance_profile_name": "MetaduskDIIProductionInstanceProfile",
    "subnet_id": "subnet-dii-private",
    "security_group_ids": ["sg-base", "sg-temp"],
    "associate_public_ip_address": False,
    "ipv6_address_count": 1,
    "metadata_options": {
        "http_endpoint": "enabled",
        "http_tokens": "required",
        "http_put_response_hop_limit": 2,
    },
    "root_volume": {
        "device_name": "/dev/xvda",
        "encrypted": True,
        "volume_type": "gp3",
        "volume_size_gib": 30,
        "delete_on_termination": True,
    },
    "user_data_present": False,
}


class FakeEC2:
    def __init__(self):
        self.data = {
            "ImageId": "ami-dii",
            "InstanceType": "t3.medium",
            "IamInstanceProfile": {"Name": "MetaduskDIIProductionInstanceProfile"},
            "NetworkInterfaces": [{
                "DeviceIndex": 0,
                "SubnetId": "subnet-dii-private",
                "Groups": ["sg-base", "sg-temp"],
                "AssociatePublicIpAddress": False,
                "Ipv6AddressCount": 1,
                "DeleteOnTermination": True,
            }],
            "MetadataOptions": {
                "HttpEndpoint": "enabled",
                "HttpTokens": "required",
                "HttpPutResponseHopLimit": 2,
            },
            "BlockDeviceMappings": [{
                "DeviceName": "/dev/xvda",
                "Ebs": {
                    "Encrypted": True,
                    "VolumeType": "gp3",
                    "VolumeSize": 30,
                    "DeleteOnTermination": True,
                },
            }],
        }

    def describe_launch_template_versions(self, **kwargs):
        return {"LaunchTemplateVersions": [{"LaunchTemplateData": self.data}]}


class LaunchTemplateVerifierTests(unittest.TestCase):
    def test_accepts_hardened_private_launch_template(self):
        findings = MODULE.verify(CONFIG, FakeEC2())
        self.assertEqual(len(findings), 5)
        self.assertIn("No user data or embedded bootstrap secrets: PASS", findings)

    def test_rejects_public_ipv4(self):
        ec2 = FakeEC2()
        ec2.data["NetworkInterfaces"][0]["AssociatePublicIpAddress"] = True
        with self.assertRaisesRegex(RuntimeError, "public IPv4"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_imdsv1(self):
        ec2 = FakeEC2()
        ec2.data["MetadataOptions"]["HttpTokens"] = "optional"
        with self.assertRaisesRegex(RuntimeError, "HttpTokens"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_unencrypted_root_volume(self):
        ec2 = FakeEC2()
        ec2.data["BlockDeviceMappings"][0]["Ebs"]["Encrypted"] = False
        with self.assertRaisesRegex(RuntimeError, "Encrypted"):
            MODULE.verify(CONFIG, ec2)

    def test_rejects_user_data(self):
        ec2 = FakeEC2()
        ec2.data["UserData"] = "ZWNobyBzZWNyZXQ="
        with self.assertRaisesRegex(RuntimeError, "user-data"):
            MODULE.verify(CONFIG, ec2)


if __name__ == "__main__":
    unittest.main()
