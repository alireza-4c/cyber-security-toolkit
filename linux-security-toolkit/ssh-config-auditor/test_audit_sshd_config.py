import tempfile
import unittest
from pathlib import Path

from audit_sshd_config import parse_global_options


class ParseGlobalOptionsTests(unittest.TestCase):
    def test_reads_global_directives_case_insensitively(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "sshd_config"
            config.write_text(
                "# comment\nPermitRootLogin no\npasswordauthentication yes\n",
                encoding="utf-8",
            )
            self.assertEqual(
                parse_global_options(config),
                {"permitrootlogin": "no", "passwordauthentication": "yes"},
            )

    def test_ignores_comments_and_stops_before_match_block(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "sshd_config"
            config.write_text(
                "PermitRootLogin no # global policy\n"
                "Match User legacy\n"
                "    PasswordAuthentication yes\n",
                encoding="utf-8",
            )
            self.assertEqual(
                parse_global_options(config),
                {"permitrootlogin": "no"},
            )

    def test_last_global_occurrence_is_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "sshd_config"
            config.write_text(
                "MaxAuthTries 6\nMaxAuthTries 4\n",
                encoding="utf-8",
            )
            self.assertEqual(parse_global_options(config)["maxauthtries"], "4")


if __name__ == "__main__":
    unittest.main()
