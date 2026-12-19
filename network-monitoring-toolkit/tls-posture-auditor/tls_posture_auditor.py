#!/usr/bin/env python3
"""Offline TLS posture report auditor. Reads JSON; never opens network connections."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")
WEAK_SIGNATURE_MARKERS = ("MD5", "SHA1", "SHA-1")


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    normalized = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def audit_report(report: dict[str, Any], days: int = 30, now: datetime | None = None) -> list[dict[str, str]]:
    """Return heuristic findings for one normalized TLS inspection record."""
    if days < 0:
        raise ValueError("days must be zero or greater")
    if not isinstance(report, dict):
        raise ValueError("each report must be a JSON object")
    required = ("host", "tls_version", "not_after", "cipher")
    missing = [key for key in required if not report.get(key)]
    if missing:
        raise ValueError("missing required fields: " + ", ".join(missing))

    findings: list[dict[str, str]] = []
    def add(severity: str, code: str, detail: str) -> None:
        findings.append({"severity": severity, "code": code, "host": str(report["host"]), "detail": detail})

    version = str(report["tls_version"]).upper().replace(" ", "")
    if version in {"TLSV1", "TLSV1.0", "TLS1.0", "TLSV1.1", "TLS1.1"}:
        add("HIGH", "LEGACY_TLS_VERSION", f"Legacy protocol reported: {report['tls_version']}")

    expiry = parse_time(str(report["not_after"]))
    reference = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    remaining = (expiry - reference).total_seconds() / 86400
    if remaining < 0:
        add("CRITICAL", "CERTIFICATE_EXPIRED", f"Certificate expired {-remaining:.1f} days ago")
    elif remaining <= days:
        add("MEDIUM", "CERTIFICATE_EXPIRING", f"Certificate expires in {remaining:.1f} days")

    cipher = str(report["cipher"]).upper()
    if any(marker in cipher for marker in WEAK_CIPHER_MARKERS):
        add("HIGH", "WEAK_CIPHER", f"Cipher name contains a weak marker: {report['cipher']}")

    signature = str(report.get("signature_algorithm", "")).upper().replace("_", "-")
    if any(marker in signature for marker in WEAK_SIGNATURE_MARKERS):
        add("HIGH", "WEAK_SIGNATURE", f"Legacy signature algorithm reported: {report['signature_algorithm']}")

    sans = report.get("subject_alt_names")
    if not isinstance(sans, list) or not sans:
        add("MEDIUM", "MISSING_SAN", "No Subject Alternative Name entries were supplied")

    if report.get("hostname_verified") is False:
        add("CRITICAL", "HOSTNAME_VERIFICATION_FAILED", "The recorded hostname verification result is false")
    if report.get("chain_verified") is False:
        add("CRITICAL", "CERTIFICATE_CHAIN_UNVERIFIED", "The recorded certificate-chain verification result is false")

    return findings


def load_reports(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("input must be a JSON object or an array of objects")
    if not all(isinstance(item, dict) for item in data):
        raise ValueError("every report entry must be a JSON object")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit normalized TLS inspection reports offline.")
    parser.add_argument("--input", required=True, type=Path, help="Path to a JSON report or array of reports")
    parser.add_argument("--days", type=int, default=30, help="Warn when a certificate expires within this many days (default: 30)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        reports = load_reports(args.input)
        results = []
        for report in reports:
            results.append({"host": report.get("host", "unknown"), "findings": audit_report(report, args.days)})
        if args.json:
            print(json.dumps(results, indent=2, ensure_ascii=False))
        else:
            for result in results:
                print(f"\n{result['host']}: {len(result['findings'])} finding(s)")
                for finding in result["findings"]:
                    print(f"[{finding['severity']}] {finding['code']}: {finding['detail']}")
                if not result["findings"]:
                    print("No configured checks triggered.")
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
