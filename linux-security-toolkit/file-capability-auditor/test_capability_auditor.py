import unittest
from capability_auditor import analyze

class CapabilityAuditorTests(unittest.TestCase):
    def test_detects_setuid_as_high(self):
        r = analyze("/usr/bin/example cap_setuid=ep")
        self.assertEqual(r["findings"][0]["capability"], "cap_setuid")
        self.assertEqual(r["findings"][0]["severity"], "high")

    def test_detects_multiple_capabilities(self):
        r = analyze("/usr/bin/tool cap_net_raw,cap_net_admin=ep")
        self.assertEqual(len(r["findings"]), 2)

    def test_ignores_unlisted_capability(self):
        self.assertEqual(analyze("/usr/bin/web cap_net_bind_service=ep")["findings"], [])

    def test_ignores_comments_and_blank_lines(self):
        r = analyze("# comment\\n\\n/usr/bin/a cap_sys_admin=ep")
        self.assertEqual(r["summary"]["parsed_entries"], 1)

    def test_counts_unparsed_lines(self):
        self.assertEqual(analyze("not a getcap line")["summary"]["ignored_lines"], 1)

    def test_clean_input_has_no_findings(self):
        self.assertEqual(analyze("/usr/bin/web cap_net_bind_service=ep")["summary"]["findings"], 0)

if __name__ == "__main__":
    unittest.main()
