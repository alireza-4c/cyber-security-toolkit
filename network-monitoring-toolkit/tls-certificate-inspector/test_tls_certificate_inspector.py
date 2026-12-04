import unittest
from datetime import datetime, timezone
from tls_certificate_inspector import summarize_certificate


class CertificateSummaryTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.cert = {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "subjectAltName": (("DNS", "example.test"), ("DNS", "*.example.test")),
            "notAfter": "Jan 11 00:00:00 2030 GMT",
        }

    def test_extracts_identity_and_sans(self):
        result = summarize_certificate(self.cert, self.now)
        self.assertEqual(result["subject_common_name"], "example.test")
        self.assertEqual(result["issuer"], "Example CA")
        self.assertEqual(result["subject_alt_names"],
                         ["example.test", "*.example.test"])

    def test_calculates_remaining_days(self):
        result = summarize_certificate(self.cert, self.now)
        self.assertAlmostEqual(result["days_until_expiry"], 10.0)

    def test_rejects_empty_certificate(self):
        with self.assertRaises(ValueError):
            summarize_certificate({}, self.now)


if __name__ == "__main__":
    unittest.main()
