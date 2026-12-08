#!/usr/bin/env python3
"""Read-only baseline checks for the global section of an OpenSSH server config.

This intentionally does not resolve Include directives or evaluate Match blocks.
For effective configuration, validate with: sshd -T
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

RULES = {
    "permitrootlogin": ("no", "Disable direct root SSH login."),
    "passwordauthentication": ("no", "Prefer key-based authentication where operationally appropriate."),
    "permitemptypasswords": ("no", "Never allow empty passwords."),
    "pubkeyauthentication": ("yes", "Keep public-key authentication enabled if it is part of your access design."),
    "x11forwarding": ("no", "Disable X11 forwarding unless explicitly required."),
    "maxauthtries": (4, "Limit authentication attempts per connection."),
    "logingracetime": (60, "Keep the authentication window short (seconds)."),
    "clientaliveinterval": (300, "Enable an idle-session liveness check (seconds)."),
    "clientalivecountmax": (3, "Bound unanswered client-alive probes."),
}


def parse_global_options(path: Path) -> dict[str, str]:
    options: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}") from exc

    for number, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts[0].lower() == "match":
            break
        if len(parts) >= 2:
            # OpenSSH generally uses the last occurrence for a global option.
            options[parts[0].lower()] = parts[1].lower()
    return options


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit selected global sshd_config settings (read-only)."
    )
    parser.add_argument(
        "config", nargs="?", default="/etc/ssh/sshd_config",
        help="Path to sshd_config (default: /etc/ssh/sshd_config)",
    )
    args = parser.parse_args()
    path = Path(args.config)

    try:
        options = parse_global_options(path)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"OpenSSH configuration baseline: {path}")
    print("Scope: global directives before the first Match block; Include files are not expanded.\n")

    failures = 0
    for key, (expected, rationale) in RULES.items():
        actual = options.get(key)
        if actual is None:
            status, detail = "REVIEW", f"not explicitly set (expected {expected})"
            failures += 1
        elif isinstance(expected, int):
            try:
                value = int(actual)
                passed = value <= expected if key in {"maxauthtries", "logingracetime", "clientalivecountmax"} else value >= expected
            except ValueError:
                passed, value = False, actual
            status = "PASS" if passed else "FAIL"
            detail = f"configured={value}; baseline={expected}"
            if not passed:
                failures += 1
        else:
            passed = actual == expected
            status = "PASS" if passed else "FAIL"
            detail = f"configured={actual}; expected={expected}"
            if not passed:
                failures += 1
        print(f"[{status}] {key}: {detail}")
        print(f"       {rationale}")

    print("\nImportant: this is a lightweight file-level review, not an effective-configuration parser.")
    print("Check Include and Match behavior with 'sshd -T' (and, when needed, 'sshd -T -C ...').")
    print("Validate syntax before reload: 'sshd -t'. Keep an existing session open while testing changes.")
    print(f"\nSummary: {failures} item(s) require review.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
