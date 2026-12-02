import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from http_header_audit import AuditError, audit_url, inspect_headers


class TestHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        self.send_response(200)
        if self.path == "/headers":
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=()")
            self.send_header("Set-Cookie", "sessionid=dummy-value; Path=/; HttpOnly; SameSite=Lax")
        self.end_headers()

    def log_message(self, _format, *args):
        pass


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_reads_security_headers_and_does_not_print_cookie_value(self):
        report = audit_url(self.base_url + "/headers")
        statuses = {finding.name: finding.status for finding in report.findings}
        self.assertEqual(report.status_code, 200)
        self.assertEqual(statuses["Content-Security-Policy"], "PASS")
        self.assertEqual(statuses["Clickjacking protection"], "PASS")
        self.assertEqual(statuses["X-Content-Type-Options"], "PASS")
        self.assertEqual(report.cookie_findings[0].status, "PASS")
        self.assertNotIn("dummy-value", report.cookie_findings[0].detail)

    def test_missing_headers_are_reported_as_warnings(self):
        report = audit_url(self.base_url + "/plain")
        statuses = {finding.name: finding.status for finding in report.findings}
        self.assertEqual(statuses["Content-Security-Policy"], "WARN")
        self.assertEqual(statuses["Clickjacking protection"], "WARN")
        self.assertEqual(statuses["Strict-Transport-Security"], "SKIP")

    def test_redirect_is_not_followed(self):
        report = audit_url(self.base_url + "/redirect")
        self.assertEqual(report.status_code, 302)

    def test_https_hsts_and_frame_ancestors(self):
        findings, _ = inspect_headers(
            "https://example.invalid",
            {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            },
        )
        statuses = {finding.name: finding.status for finding in findings}
        self.assertEqual(statuses["Strict-Transport-Security"], "PASS")
        self.assertEqual(statuses["Clickjacking protection"], "PASS")

    def test_https_cookie_without_secure_is_flagged(self):
        _, cookies = inspect_headers(
            "https://example.invalid",
            {"Set-Cookie": "sessionid=secret-value; HttpOnly; SameSite=Lax"},
        )
        self.assertEqual(cookies[0].status, "WARN")
        self.assertIn("Secure", cookies[0].detail)
        self.assertNotIn("secret-value", cookies[0].detail)

    def test_rejects_unsupported_scheme_and_url_credentials(self):
        with self.assertRaises(AuditError):
            audit_url("file:///etc/passwd")
        with self.assertRaises(AuditError):
            audit_url("https://user:pass@example.invalid/")

    def test_rejects_timeout_outside_documented_range(self):
        with self.assertRaises(AuditError):
            audit_url("http://127.0.0.1/", timeout=0.1)


if __name__ == "__main__":
    unittest.main()
