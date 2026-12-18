import unittest
from ssh_auth_triage import analyze

SAMPLE = """Dec 18 host sshd[1]: Failed password for root from 203.0.113.8 port 5012 ssh2
Dec 18 host sshd[1]: Failed password for invalid user admin from 203.0.113.8 port 5013 ssh2
Dec 18 host sshd[1]: Failed password for root from 203.0.113.8 port 5014 ssh2
Dec 18 host sshd[1]: Failed password for root from 203.0.113.8 port 5015 ssh2
Dec 18 host sshd[1]: Failed password for root from 203.0.113.8 port 5016 ssh2
Dec 18 host sshd[1]: Accepted publickey for ops from 203.0.113.8 port 5017 ssh2
Dec 18 host sshd[1]: Invalid user oracle from 198.51.100.4
"""

class TriageTests(unittest.TestCase):
    def test_summary_counts(self):
        self.assertEqual(analyze(SAMPLE)["summary"], {"lines": 7, "failed_auth": 5, "accepted_auth": 1, "invalid_user": 1})
    def test_repeated_failures(self):
        self.assertIn("repeated_failed_auth", [f["type"] for f in analyze(SAMPLE)["findings"]])
    def test_failure_and_success_same_source(self):
        self.assertIn("failure_then_success_same_source", [f["type"] for f in analyze(SAMPLE)["findings"]])
    def test_invalid_user_count(self):
        self.assertEqual(analyze(SAMPLE)["summary"]["invalid_user"], 1)
    def test_threshold(self):
        self.assertNotIn("repeated_failed_auth", [f["type"] for f in analyze(SAMPLE, 6)["findings"]])
    def test_empty_input(self):
        self.assertEqual(analyze("")["findings"], [])

if __name__ == "__main__":
    unittest.main()
