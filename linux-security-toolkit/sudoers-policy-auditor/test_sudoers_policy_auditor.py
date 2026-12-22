import unittest
from sudoers_policy_auditor import audit_text

class SudoersAuditorTests(unittest.TestCase):
    def test_flags_nopasswd_and_unrestricted_admin(self):
        findings=audit_text("alice ALL=(ALL:ALL) NOPASSWD: ALL")
        self.assertEqual({f["rule"] for f in findings},{"NOPASSWD","unrestricted-admin"})
    def test_flags_defaults_no_authenticate(self):
        findings=audit_text("Defaults:ops !authenticate")
        self.assertEqual(findings[0]["rule"],"!authenticate")
    def test_flags_command_wildcard(self):
        findings=audit_text("%ops ALL=(root) /usr/bin/systemctl *")
        self.assertEqual(findings[0]["rule"],"command-wildcard")
    def test_ignores_comments_and_safe_narrow_rule(self):
        text="# alice ALL=(ALL) NOPASSWD: ALL\nbackup ALL=(root) /usr/bin/rsync"
        self.assertEqual(audit_text(text),[])
    def test_multiple_lines_keep_line_numbers(self):
        findings=audit_text("# header\n\nuser ALL=(ALL) NOPASSWD: ALL")
        self.assertEqual(findings[0]["line"],"3")

if __name__=="__main__":
    unittest.main()
