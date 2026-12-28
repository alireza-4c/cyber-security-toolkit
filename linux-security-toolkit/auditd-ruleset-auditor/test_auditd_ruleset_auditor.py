import unittest
from auditd_ruleset_auditor import audit, parse_rules

BASELINE = """
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/ssh/sshd_config -p wa -k sshd
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-e 2
"""

class ParserTests(unittest.TestCase):
    def test_comments_and_blank_lines(self):
        self.assertEqual(parse_rules("# comment\n\n-w /etc/passwd -p wa"), [["-w", "/etc/passwd", "-p", "wa"]])

    def test_quoted_tokens(self):
        self.assertEqual(parse_rules('-a always,exit -F key="process audit"')[0][-1], "key=process audit")

class AuditTests(unittest.TestCase):
    def test_complete_sample(self):
        self.assertEqual(audit(BASELINE)["summary"]["findings"], 0)

    def test_missing_watch(self):
        ids = {x["rule_id"] for x in audit(BASELINE.replace("-w /etc/shadow -p wa -k identity\n", ""))["findings"]}
        self.assertIn("watch:/etc/shadow", ids)

    def test_read_only_watch_is_not_enough(self):
        ids = {x["rule_id"] for x in audit(BASELINE.replace("-w /etc/passwd -p wa", "-w /etc/passwd -p r"))["findings"]}
        self.assertIn("watch:/etc/passwd", ids)

    def test_execve_needs_arch_filter(self):
        ids = {x["rule_id"] for x in audit(BASELINE.replace("-F arch=b64 ", ""))["findings"]}
        self.assertIn("syscall:execve", ids)

    def test_time_calls(self):
        ids = {x["rule_id"] for x in audit(BASELINE.replace("adjtimex,settimeofday,clock_settime", "adjtimex,settimeofday"))["findings"]}
        self.assertIn("syscall:time-change", ids)

    def test_immutable_mode(self):
        ids = {x["rule_id"] for x in audit(BASELINE.replace("-e 2", ""))["findings"]}
        self.assertIn("control:immutable", ids)

    def test_empty_ruleset(self):
        result = audit("")
        self.assertEqual(result["summary"]["high"], 6)
        self.assertEqual(result["summary"]["findings"], 9)

if __name__ == "__main__":
    unittest.main()
