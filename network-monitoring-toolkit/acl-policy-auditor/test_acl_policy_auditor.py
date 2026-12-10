import unittest

from acl_policy_auditor import audit_lines


class AclPolicyAuditorTests(unittest.TestCase):
    def test_detects_permit_ip_any_any(self):
        result = audit_lines(["permit ip any any"])
        self.assertEqual(result.entries, 1)
        self.assertTrue(any(f.severity == "high" for f in result.findings))

    def test_detects_telnet_permit(self):
        result = audit_lines(["permit tcp 10.0.0.0 0.0.0.255 any eq 23"])
        self.assertTrue(any("Telnet" in f.message for f in result.findings))

    def test_ignores_comments_and_blank_lines(self):
        result = audit_lines(["", "! generated config", " deny ip any any"])
        self.assertEqual(result.entries, 1)
        self.assertEqual(result.findings, [])

    def test_reports_unparsed_short_rule(self):
        result = audit_lines(["permit tcp"])
        self.assertEqual(result.entries, 1)
        self.assertEqual(result.findings[0].severity, "info")


if __name__ == "__main__":
    unittest.main()
