import unittest

from access_log_analyzer import analyze, parse_line

SAMPLE = '203.0.113.10 - - [13/Dec/2026:08:00:00 +0330] "GET /.env HTTP/1.1" 404 12 "-" "curl/8.0"\n'


class AccessLogAnalyzerTests(unittest.TestCase):
    def test_parse_combined_log(self):
        record = parse_line(SAMPLE)
        self.assertEqual(record.ip, "203.0.113.10")
        self.assertEqual(record.status, 404)
        self.assertEqual(record.path, "/.env")

    def test_malformed_line_counted(self):
        result = analyze(["not a log line\n"])
        self.assertEqual(result["summary"]["malformed_lines"], 1)
        self.assertEqual(result["summary"]["parsed_lines"], 0)

    def test_sensitive_path_probe(self):
        result = analyze([SAMPLE])
        self.assertIn("sensitive_path_probe", [x["type"] for x in result["findings"]])

    def test_repeated_auth_errors_threshold(self):
        lines = [SAMPLE.replace("404", "401") for _ in range(3)]
        result = analyze(lines, threshold=3)
        self.assertIn("repeated_auth_errors", [x["type"] for x in result["findings"]])

    def test_scanner_user_agent(self):
        line = SAMPLE.replace("curl/8.0", "sqlmap/1.8")
        result = analyze([line])
        self.assertIn("scanner_user_agent", [x["type"] for x in result["findings"]])

    def test_threshold_validation(self):
        with self.assertRaises(ValueError):
            analyze([], threshold=0)


if __name__ == "__main__":
    unittest.main()
