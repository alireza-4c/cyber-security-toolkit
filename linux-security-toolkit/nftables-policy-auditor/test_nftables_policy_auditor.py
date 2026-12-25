import unittest
from nftables_policy_auditor import audit

SAMPLE = """table inet filter {
 chain input {
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  ct state established,related accept
  ip saddr 0.0.0.0/0 tcp dport 22 accept
  tcp dport 443 accept
 }
}
"""
class AuditorTests(unittest.TestCase):
 def test_detects_any_source_accept(self): self.assertIn("ANY_SOURCE_ACCEPT",[x["code"] for x in audit(SAMPLE)["findings"]])
 def test_detects_sensitive_port(self): self.assertIn("SENSITIVE_TCP_PORT_ACCEPT",[x["code"] for x in audit(SAMPLE)["findings"]])
 def test_https_not_sensitive(self): self.assertNotIn("SENSITIVE_TCP_PORT_ACCEPT",[x["code"] for x in audit(SAMPLE)["findings"] if "443" in x["evidence"]])
 def test_accept_policy(self): self.assertIn("ACCEPT_DEFAULT_POLICY",[x["code"] for x in audit("chain input { type filter hook input priority 0; policy accept; }")["findings"]])
 def test_clean_drop_policy(self): self.assertEqual(0,audit("chain input { type filter hook input priority 0; policy drop; }")["finding_count"])
 def test_comments_ignored(self): self.assertEqual(0,audit("# tcp dport 22 accept\\n")["finding_count"])
if __name__ == "__main__": unittest.main()
