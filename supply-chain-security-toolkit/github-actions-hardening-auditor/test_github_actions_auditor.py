import unittest
from github_actions_auditor import audit
class AuditorTests(unittest.TestCase):
 def test_pull_request_target(self): self.assertIn("DANGEROUS_TRIGGER",[x["rule"] for x in audit("on:\n  pull_request_target:\n")["findings"]])
 def test_write_all(self): self.assertIn("WRITE_ALL_PERMISSIONS",[x["rule"] for x in audit("permissions: write-all\n")["findings"]])
 def test_unpinned_action(self): self.assertIn("UNPINNED_ACTION",[x["rule"] for x in audit("steps:\n - uses: actions/checkout@v4\n")["findings"]])
 def test_sha_pin(self): self.assertNotIn("UNPINNED_ACTION",[x["rule"] for x in audit("permissions:\n  contents: read\nsteps:\n - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n")["findings"]])
 def test_persistent_credentials(self): self.assertIn("PERSISTENT_CREDENTIALS",[x["rule"] for x in audit("steps:\n - uses: actions/checkout@v4\n   with:\n     persist-credentials: true\n")["findings"]])
 def test_missing_permissions(self): self.assertIn("MISSING_EXPLICIT_PERMISSIONS",[x["rule"] for x in audit("name: test\n")["findings"]])
 def test_clean_minimal(self): self.assertEqual(0,audit("name: safe\npermissions:\n  contents: read\n")["summary"]["total"])
if __name__=="__main__": unittest.main()
