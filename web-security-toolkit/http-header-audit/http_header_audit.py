#!/usr/bin/env python3
"""Audit common HTTP security headers on one explicitly authorized URL.

The checker sends one HEAD request, does not follow redirects, and never reads
response bodies. It is a configuration aid, not a vulnerability scanner.
"""
from __future__ import annotations

import argparse
import re
import ssl
import sys
from dataclasses import dataclass
from email.message import Message
from typing import Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

USER_AGENT = "HTTPHeaderAudit/1.0 (+https://github.com/alireza-4c/cyber-security-toolkit)"


class AuditError(ValueError):
    """Raised when the URL cannot be checked safely or the request fails."""


@dataclass(frozen=True)
class Finding:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class AuditReport:
    url: str
    status_code: int
    findings: tuple[Finding, ...]
    cookie_findings: tuple[Finding, ...]


def _header_value(headers: Mapping[str, str] | Message, name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return str(value).strip()
    return None


def _header_values(headers: Mapping[str, str] | Message, name: str) -> list[str]:
    if hasattr(headers, "get_all"):
        values = headers.get_all(name, [])  # type: ignore[attr-defined]
        if values:
            return [str(value) for value in values]
    value = _header_value(headers, name)
    return [value] if value else []


def _has_frame_ancestors(csp: str | None) -> bool:
    if not csp:
        return False
    for directive in csp.split(";"):
        parts = directive.strip().split()
        if parts and parts[0].lower() == "frame-ancestors":
            return True
    return False


def inspect_headers(
    url: str, headers: Mapping[str, str] | Message
) -> tuple[tuple[Finding, ...], tuple[Finding, ...]]:
    """Evaluate response headers without making a network request (also used by tests)."""
    scheme = urlsplit(url).scheme.lower()
    findings: list[Finding] = []

    hsts = _header_value(headers, "Strict-Transport-Security")
    if scheme != "https":
        findings.append(Finding("Strict-Transport-Security", "SKIP", "Only applies to HTTPS responses."))
    elif not hsts:
        findings.append(Finding("Strict-Transport-Security", "WARN", "Missing on an HTTPS response."))
    else:
        match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if match and int(match.group(1)) > 0:
            findings.append(Finding("Strict-Transport-Security", "PASS", f"Present (max-age={match.group(1)})."))
        else:
            findings.append(Finding("Strict-Transport-Security", "WARN", "Present, but max-age is missing or zero."))

    csp = _header_value(headers, "Content-Security-Policy")
    findings.append(Finding(
        "Content-Security-Policy", "PASS" if csp else "WARN",
        "Present; policy quality requires application-specific review." if csp else "Missing. Define a policy appropriate for the application."))

    xcto = _header_value(headers, "X-Content-Type-Options")
    if not xcto:
        findings.append(Finding("X-Content-Type-Options", "WARN", "Missing; consider nosniff."))
    elif xcto.lower() == "nosniff":
        findings.append(Finding("X-Content-Type-Options", "PASS", "Set to nosniff."))
    else:
        findings.append(Finding("X-Content-Type-Options", "WARN", f"Unexpected value: {xcto}."))

    xfo = _header_value(headers, "X-Frame-Options")
    if _has_frame_ancestors(csp):
        findings.append(Finding("Clickjacking protection", "PASS", "CSP frame-ancestors directive is present."))
    elif xfo and xfo.upper() in {"DENY", "SAMEORIGIN"}:
        findings.append(Finding("Clickjacking protection", "PASS", f"X-Frame-Options is {xfo.upper()}."))
    elif xfo:
        findings.append(Finding("Clickjacking protection", "WARN", f"Review X-Frame-Options value: {xfo}."))
    else:
        findings.append(Finding("Clickjacking protection", "WARN", "Neither CSP frame-ancestors nor a recognized X-Frame-Options value was found."))

    referrer = _header_value(headers, "Referrer-Policy")
    recognized = {
        "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin",
        "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin",
    }
    if not referrer:
        findings.append(Finding("Referrer-Policy", "WARN", "Missing; choose a policy that matches privacy requirements."))
    else:
        effective = referrer.split(",")[-1].strip().lower()
        if effective in recognized:
            findings.append(Finding("Referrer-Policy", "PASS", f"Present ({effective})."))
        else:
            findings.append(Finding("Referrer-Policy", "WARN", f"Review policy value: {referrer}."))

    permissions = _header_value(headers, "Permissions-Policy")
    findings.append(Finding(
        "Permissions-Policy", "PASS" if permissions else "WARN",
        "Present; verify directives against required browser features." if permissions else "Missing; consider explicitly restricting unused browser features."))

    cookie_findings: list[Finding] = []
    for raw_cookie in _header_values(headers, "Set-Cookie"):
        parts = [part.strip() for part in raw_cookie.split(";")]
        cookie_name = parts[0].split("=", 1)[0].strip() if parts else "(unnamed cookie)"
        attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
        missing = []
        if scheme == "https" and "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if not any(part.startswith("samesite=") for part in (p.lower() for p in parts[1:])):
            missing.append("SameSite")
        if missing:
            cookie_findings.append(Finding(f"Cookie {cookie_name}", "WARN", "Missing: " + ", ".join(missing) + "."))
        else:
            cookie_findings.append(Finding(f"Cookie {cookie_name}", "PASS", "Secure cookie attributes are present."))

    return tuple(findings), tuple(cookie_findings)


class _NoRedirect(HTTPRedirectHandler):
    """Return redirect responses to the caller instead of following them."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def audit_url(url: str, timeout: float = 5.0) -> AuditReport:
    """Send one HEAD request to a single URL and inspect its response headers."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise AuditError("URL scheme must be http or https")
        if not parsed.hostname:
            raise AuditError("URL must include a hostname")
        if parsed.username is not None or parsed.password is not None:
            raise AuditError("URLs containing usernames or passwords are not accepted")
        _ = parsed.port
    except ValueError as exc:
        if isinstance(exc, AuditError):
            raise
        raise AuditError(f"Invalid URL: {exc}") from exc

    if not 0.5 <= timeout <= 20:
        raise AuditError("timeout must be between 0.5 and 20 seconds")

    request = Request(url, method="HEAD", headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    opener = build_opener(_NoRedirect())
    response = None
    try:
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise AuditError(f"Request failed: {reason}") from exc
        status_code = int(response.getcode())
        findings, cookie_findings = inspect_headers(url, response.headers)
        return AuditReport(url, status_code, findings, cookie_findings)
    finally:
        if response is not None:
            response.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check common HTTP security headers on one authorized URL using a single HEAD request."
    )
    parser.add_argument("url", help="one http:// or https:// URL you own or are authorized to assess")
    parser.add_argument("-t", "--timeout", type=float, default=5.0,
                        help="request timeout in seconds (0.5-20; default: 5)")
    return parser


def print_report(report: AuditReport) -> None:
    print(f"URL: {report.url}")
    print(f"HTTP status: {report.status_code}")
    if 300 <= report.status_code < 400:
        print("Redirect response detected; it was not followed.")
    print("\nSecurity headers:")
    for finding in report.findings:
        print(f"  [{finding.status:4}] {finding.name}: {finding.detail}")
    if report.cookie_findings:
        print("\nSet-Cookie attributes (cookie values are not displayed):")
        for finding in report.cookie_findings:
            print(f"  [{finding.status:4}] {finding.name}: {finding.detail}")
    counts = {status: sum(item.status == status for item in report.findings + report.cookie_findings)
              for status in ("PASS", "WARN", "SKIP")}
    print(f"\nSummary: {counts['PASS']} pass, {counts['WARN']} warning(s), {counts['SKIP']} not applicable.")
    print("Note: header presence does not prove that a policy is correctly configured.")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = audit_url(args.url, args.timeout)
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
