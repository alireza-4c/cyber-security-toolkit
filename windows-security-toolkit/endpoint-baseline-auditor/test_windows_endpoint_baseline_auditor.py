import unittest
from windows_endpoint_baseline_auditor import evaluate

class BaselineTests(unittest.TestCase):
    def test_secure_snapshot_passes(self):
        checks = {"smb1_enabled": False, "llmnr_enabled": False, "rdp_nla_enabled": True,
                  "uac_enabled": True, "defender_realtime_enabled": True,
                  "firewall_domain_enabled": True, "firewall_private_enabled": True,
                  "firewall_public_enabled": True}
        self.assertTrue(all(x["status"] == "PASS" for x in evaluate({"checks": checks})))

    def test_insecure_values_need_review(self):
        findings = evaluate({"checks": {"smb1_enabled": True, "llmnr_enabled": True,
                                        "rdp_nla_enabled": False}})
        statuses = {x["check"]: x["status"] for x in findings}
        self.assertEqual(statuses["smb1_enabled"], "REVIEW")
        self.assertEqual(statuses["llmnr_enabled"], "REVIEW")
        self.assertEqual(statuses["rdp_nla_enabled"], "REVIEW")

    def test_missing_values_are_unknown(self):
        self.assertTrue(all(x["status"] == "UNKNOWN" for x in evaluate({"checks": {}})))

    def test_non_boolean_values_are_unknown(self):
        findings = evaluate({"checks": {"uac_enabled": "true"}})
        self.assertEqual(next(x for x in findings if x["check"] == "uac_enabled")["status"], "UNKNOWN")

    def test_checks_must_be_object(self):
        with self.assertRaises(ValueError):
            evaluate({"checks": []})

    def test_root_must_be_object(self):
        with self.assertRaises(ValueError):
            evaluate([])

if __name__ == "__main__":
    unittest.main()
