#!/usr/bin/env python3
"""Inspect the TLS certificate presented by one explicitly selected host."""
import argparse
import json
import socket
import ssl
from datetime import datetime, timezone


def summarize_certificate(cert, now=None):
    """Return a compact summary from ssl.SSLSocket.getpeercert() output."""
    if not cert:
        raise ValueError("The peer did not provide a decoded certificate")
    now = now or datetime.now(timezone.utc)
    expiry = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc
    )
    sans = [value for kind, value in cert.get("subjectAltName", ())
            if kind == "DNS"]
    issuer = cert.get("issuer", ())
    issuer_parts = [
        value for group in issuer for key, value in group
        if key in ("organizationName", "commonName")
    ]
    return {
        "subject_common_name": next(
            (value for group in cert.get("subject", ())
             for key, value in group if key == "commonName"), None
        ),
        "issuer": ", ".join(issuer_parts) or None,
        "subject_alt_names": sans,
        "not_after_utc": expiry.isoformat(),
        "days_until_expiry": (expiry - now).total_seconds() / 86400,
    }


def inspect_host(host, port=443, timeout=5.0):
    """Perform one verified TLS handshake to host:port and summarize its peer."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            summary = summarize_certificate(cert)
            summary.update({
                "host": host,
                "port": port,
                "tls_version": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else None,
                "certificate_verified": True,
            })
            return summary


def main():
    parser = argparse.ArgumentParser(
        description="Inspect the verified TLS certificate of one host."
    )
    parser.add_argument("host", help="DNS hostname you are authorized to inspect")
    parser.add_argument("--port", type=int, default=443,
                        help="TLS service port (default: 443)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="connection timeout in seconds (default: 5)")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not 0 < args.timeout <= 60:
        parser.error("--timeout must be greater than 0 and at most 60")
    try:
        result = inspect_host(args.host, args.port, args.timeout)
    except (OSError, ssl.SSLError, ValueError, KeyError) as exc:
        parser.exit(2, f"TLS inspection failed: {exc}\n")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for key, value in result.items():
            print(f"{key}: {value}")


if __name__ == "__main__":
    main()
