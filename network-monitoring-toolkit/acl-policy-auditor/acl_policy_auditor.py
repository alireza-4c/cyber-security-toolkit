#!/usr/bin/env python3
"""Offline, heuristic auditor for Cisco IOS-style IPv4 ACL entries.

This tool reads a local configuration export. It does not connect to devices,
change configurations, or prove that a rule is reachable/effective.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass
class Finding:
    line: int
    severity: str
    rule: str
    message: str
    recommendation: str


@dataclass
class AuditResult:
    source: str
    entries: int
    findings: list[Finding]

    @property
    def summary(self) -> dict[str, int]:
        return {
            level: sum(1 for item in self.findings if item.severity == level)
            for level in ("high", "medium", "low", "info")
        }


SERVICE_PORTS = {
    "21": ("FTP", "high", "Avoid cleartext FTP; use SFTP or another protected transfer method."),
    "23": ("Telnet", "high", "Disable Telnet and administer devices through SSH."),
    "80": ("HTTP", "medium", "Prefer HTTPS for management interfaces where supported."),
    "3389": ("RDP", "medium", "Restrict RDP to trusted management sources and use a secure gateway or VPN."),
    "5900": ("VNC", "medium", "Restrict VNC to trusted management sources and protect the session."),
}


def _is_any(token: str) -> bool:
    return token.lower() in {"any", "0.0.0.0/0"}


def _parse_rule(line: str) -> list[str] | None:
    clean = line.strip()
    if not clean or clean.startswith(("!", "#")):
        return None
    clean = re.sub(r"^\d+\s+", "", clean)
    tokens = clean.split()
    if not tokens or tokens[0].lower() not in {"permit", "deny"}:
        return None
    return tokens


def audit_lines(lines: Iterable[str], source: str = "<memory>") -> AuditResult:
    findings: list[Finding] = []
    entries = 0

    for line_no, raw in enumerate(lines, start=1):
        tokens = _parse_rule(raw)
        if not tokens:
            continue
        entries += 1
        action = tokens[0].lower()
        protocol = tokens[1].lower() if len(tokens) > 1 else "unknown"
        # This auditor intentionally supports a conservative subset of IOS ACL syntax.
        # It inspects the common protocol/source/wildcard/destination positions.
        if len(tokens) < 5:
            findings.append(Finding(
                line_no, "info", raw.strip(),
                "Rule was not fully parsed by the supported IOS ACL subset.",
                "Review this entry manually; object-groups, named services, IPv6, and other syntax may need a full parser."
            ))
            continue

        source = tokens[2].lower()
        destination_index = 4
        destination = tokens[destination_index].lower() if len(tokens) > destination_index else ""
        is_ip_protocol = protocol in {"ip", "tcp", "udp", "icmp"}

        if action == "permit" and protocol == "ip" and _is_any(source) and _is_any(destination):
            findings.append(Finding(
                line_no, "high", raw.strip(),
                "Permits all IPv4 traffic from any source to any destination.",
                "Replace the broad rule with narrowly scoped source, destination, protocol, and port requirements."
            ))

        if action == "permit" and is_ip_protocol and (_is_any(source) or _is_any(destination)):
            findings.append(Finding(
                line_no, "medium", raw.strip(),
                "Permit rule contains an unrestricted source or destination ('any').",
                "Confirm the business requirement and constrain the any-side to approved networks or hosts."
            ))

        # Detect common explicit destination-port syntax: eq <port>.
        for idx, token in enumerate(tokens[:-1]):
            if token.lower() == "eq":
                port = tokens[idx + 1]
                if port in SERVICE_PORTS and action == "permit":
                    service, severity, recommendation = SERVICE_PORTS[port]
                    findings.append(Finding(
                        line_no, severity, raw.strip(),
                        f"Permits traffic to {service} (TCP/UDP port {port}) where the rule applies.",
                        recommendation
                    ))
                break

    return AuditResult(source=source, entries=entries, findings=findings)


def render_text(result: AuditResult) -> str:
    lines = [
        f"ACL Policy Audit: {result.source}",
        f"Rules inspected: {result.entries}",
        "Findings: " + ", ".join(f"{k}={v}" for k, v in result.summary.items()),
        "",
    ]
    if not result.findings:
        lines.append("No heuristic findings. This is not proof that the ACL is secure.")
    for item in result.findings:
        lines.extend([
            f"[{item.severity.upper()}] line {item.line}: {item.message}",
            f"  Rule: {item.rule}",
            f"  Recommendation: {item.recommendation}",
            "",
        ])
    lines.append("NOTE: Heuristic offline review only; validate ACL order, object-groups, interfaces, direction, and device behavior manually.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a Cisco IOS-style IPv4 ACL text export (offline).")
    parser.add_argument("config", type=Path, help="Path to a local ACL/config text file")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    args = parser.parse_args()

    try:
        content = args.config.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot read {args.config}: {exc}", file=sys.stderr)
        return 2

    result = audit_lines(content.splitlines(), str(args.config))
    if args.format == "json":
        print(json.dumps({
            "source": result.source,
            "entries": result.entries,
            "summary": result.summary,
            "findings": [asdict(item) for item in result.findings],
            "limitations": "Heuristic offline review; not a complete IOS parser or proof of effective policy.",
        }, indent=2))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
