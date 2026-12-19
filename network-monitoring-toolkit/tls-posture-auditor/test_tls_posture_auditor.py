import unittest
from datetime import datetime, timezone

from tls_posture_auditor import audit_report, load_reports
from pathlib import Path

NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)


def base_report():
    return {
        "host": "unit.example.test",
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "not_after": "2027-12-19T00:00:00Z",
        "signature_algorithm": "sha256WithRSAEncryption",
        "subject_alt_names": ["DNS:unit.example.test"],
        "hostname_verified": True,
        "chain_verified": True,
    }


class TLSPostureTests(unittest.TestCase):
    def test_secure_report_has_no_findings(self):
        self.assertEqual(audit_report(base_report(), now=NOW), [])

    def test_legacy_tls_flagged(self):
        report = base_report()
        report["tls_version"] = "TLSv1.1"
        self.assertIn("LEGACY_TLS_VERSION", [f["code"] for f in audit_report(report, now=NOW)])

    def test_expired_certificate_flagged(self):
        report = base_report()
        report["not_after"] = "2026-12-18T00:00:00Z"
        self.assertIn("CERTIFICATE_EXPIRED", [f["code"] for f in audit_report(report, now=NOW)])

    def test_weak_cipher_and_signature_flagged(self):
        report = base_report()
        report["cipher"] = "3DES-CBC"
        report["signature_algorithm"] = "sha1WithRSAEncryption"
        codes = [f["code"] for f in audit_report(report, now=NOW)]
        self.assertIn("WEAK_CIPHER", codes)
        self.assertIn("WEAK_SIGNATURE", codes)

    def test_validation_failures_flagged(self):
        report = base_report()
        report["hostname_verified"] = False
        report["chain_verified"] = False
        codes = [f["code"] for f in audit_report(report, now=NOW)]
        self.assertIn("HOSTNAME_VERIFICATION_FAILED", codes)
        self.assertIn("CERTIFICATE_CHAIN_UNVERIFIED", codes)

    def test_missing_fields_rejected(self):
        with self.assertRaises(ValueError):
            audit_report({"host": "x"})

    def test_sample_file_loads_three_reports(self):
        sample = Path(__file__).with_name("sample_tls_reports.json")
        self.assertEqual(len(load_reports(sample)), 3)


if __name__ == "__main__":
    unittest.main()
