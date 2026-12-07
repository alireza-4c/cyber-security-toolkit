#!/usr/bin/env python3
"""Read-only baseline auditor for a single OpenSSH sshd_config file."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DIRECTIVE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s+(.*?)\s*$")

def parse_config(path: Path) -> tuple[dict[str, str], list[str]]:
    """Parse global directives only; do not execute commands or follow Include."""
    directives: dict[str, str] = {}
    notes: list[str] = []
    in_match = False

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}") from exc

    for line_number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        match = DIRECTIVE_RE.match(line)
        if not match:
            continue

        key, value = match.group(1).lower(), match.group(2).split("#", 1)[0].strip()
        if key == "match":
            in_match = True
            notes.append(f"Match block at line {line_number} was not evaluated.")
            continue
        if in_match:
            continue
        if key == "include":
            notes.append(f"Include at line {line_number} was not expanded: {value}")
            continue

        # OpenSSH generally uses the first obtained value for a keyword.
        directives.setdefault(key, value.split()[0] if value else "")

    return directives, notes

def audit(config: dict[str, str]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    def add(severity: str, directive: str, message: str, recommendation: str) -> None:
        findings.append({
            "severity": severity,
            "directive": directive,
            "message": message,
            "recommendation": recommendation,
        })

    def value(key: str, default: str) -> str:
        return config.get(key, default).strip().lower()

    if value("permitrootlogin", "yes") == "yes":
        add("HIGH", "PermitRootLogin", "Direct root SSH login is enabled or not explicitly restricted.",
            "Set PermitRootLogin no, or use prohibit-password only when key-based root access is justified.")
    if value("permitemptypasswords", "no") == "yes":
        add("CRITICAL", "PermitEmptyPasswords", "Empty-password logins are permitted.",
            "Set PermitEmptyPasswords no.")
    if value("passwordauthentication", "yes") == "yes":
        add("MEDIUM", "PasswordAuthentication", "Password-based SSH authentication is enabled or not explicitly disabled.",
            "Prefer key-based authentication and set PasswordAuthentication no where operationally supported.")
    if value("kbdinteractiveauthentication", "yes") == "yes":
        add("MEDIUM", "KbdInteractiveAuthentication", "Keyboard-interactive authentication is enabled or not explicitly disabled.",
            "Disable it unless it is required for a controlled MFA/PAM flow.")
    if value("x11forwarding", "yes") == "yes":
        add("LOW", "X11Forwarding", "X11 forwarding is enabled or not explicitly disabled.",
            "Set X11Forwarding no unless remote GUI forwarding is required.")
    if value("allowtcpforwarding", "yes") == "yes":
        add("INFO", "AllowTcpForwarding", "TCP forwarding is allowed by the effective default or explicit setting.",
            "Restrict forwarding with AllowTcpForwarding local/no or Match rules when it is not required.")

    for key, default, limit, severity, label in [
        ("maxauthtries", "6", 4, "LOW", "MaxAuthTries"),
        ("logingracetime", "120", 60, "LOW", "LoginGraceTime"),
    ]:
        raw = value(key, default)
        try:
            number = int(raw)
        except ValueError:
            add("REVIEW", label, f"Could not interpret value: {raw!r}.",
                f"Review {label} and confirm its effective value with sshd -T.")
        else:
            if number > limit:
                add(severity, label, f"Configured/default value {number} exceeds the baseline threshold {limit}.",
                    f"Consider setting {label} to {limit} or lower after testing.")

    if value("clientaliveinterval", "0") == "0":
        add("LOW", "ClientAliveInterval", "Server-side idle-session keepalive checks are disabled by the default or setting.",
            "Consider ClientAliveInterval 300 with ClientAliveCountMax 2, based on operational requirements.")

    return findings

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only baseline checks for a single OpenSSH server configuration file."
    )
    parser.add_argument("--config", type=Path, default=Path("/etc/ssh/sshd_config"),
                        help="Path to sshd_config (default: /etc/ssh/sshd_config)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    args = parser.parse_args()

    try:
        config, notes = parse_config(args.config)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = audit(config)
    result: dict[str, Any] = {
        "config_file": str(args.config),
        "directives_parsed": len(config),
        "findings": findings,
        "notes": notes,
        "limitations": [
            "This tool reads one file only; it does not expand Include directives.",
            "Match blocks are not evaluated.",
            "OpenSSH defaults and platform-specific behavior are not fully reconstructed.",
            "Use 'sshd -t' for syntax validation and 'sshd -T' for effective configuration."
        ],
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"SSH configuration baseline: {args.config}")
        print(f"Global directives parsed: {len(config)}")
        if not findings:
            print("No findings under this limited baseline.")
        for item in findings:
            print(f"[{item['severity']}] {item['directive']}: {item['message']}")
            print(f"  Recommendation: {item['recommendation']}")
        for note in notes:
            print(f"[NOTE] {note}")
        print("\nLimitations: Include and Match handling is intentionally out of scope.")
        print("Validate with: sudo sshd -t && sudo sshd -T")

    return 1 if any(item["severity"] in {"CRITICAL", "HIGH"} for item in findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
