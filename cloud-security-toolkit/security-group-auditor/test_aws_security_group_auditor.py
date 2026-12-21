import unittest
from aws_security_group_auditor import audit

class SecurityGroupAuditorTests(unittest.TestCase):
    def test_public_ssh_is_reported(self):
        data = {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]}]}
        codes = {f["code"] for f in audit(data)["findings"]}
        self.assertIn("PUBLIC_INGRESS", codes)
        self.assertIn("PUBLIC_SENSITIVE_PORTS", codes)

    def test_all_protocols_public_is_critical(self):
        data = {"SecurityGroups": [{"GroupId": "sg-2", "IpPermissions": [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]}]}
        self.assertIn("PUBLIC_ALL_PROTOCOLS", {f["code"] for f in audit(data)["findings"]})

    def test_ipv6_world_open(self):
        data = {"SecurityGroups": [{"GroupId": "sg-3", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
        ]}]}
        self.assertIn("PUBLIC_INGRESS", {f["code"] for f in audit(data)["findings"]})

    def test_private_cidr_not_reported(self):
        data = {"SecurityGroups": [{"GroupId": "sg-4", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
        ]}]}
        self.assertEqual(audit(data)["finding_count"], 0)

    def test_unrelated_public_web_port(self):
        data = {"SecurityGroups": [{"GroupId": "sg-5", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]}]}
        self.assertIn("PUBLIC_INGRESS", {f["code"] for f in audit(data)["findings"]})

    def test_missing_group_array_rejected(self):
        with self.assertRaises(ValueError):
            audit({})

    def test_empty_export(self):
        self.assertEqual(audit({"SecurityGroups": []})["finding_count"], 0)

if __name__ == "__main__":
    unittest.main()
