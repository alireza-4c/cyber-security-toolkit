#!/usr/bin/env python3
"""Offline evaluator for a Windows endpoint security baseline snapshot."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from typing import Any

CHECKS = {
    "smb1_enabled": ("SMBv1", False, "Disable SMBv1 unless a documented legacy dependency requires it."),
    "llmnr_enabled": ("LLMNR", False, "Disable multicast name resolution through the Windows DNS Client policy."),
    "rdp_nla_enabled": ("RDP Network Level Authentication", True, "Require Network Level Authentication for Remote Desktop."),
    "uac_enabled": ("User Account Control", True, "Keep UAC enabled; validate elevation behavior before changing policy."),
    "defender_realtime_enabled": ("Microsoft Defender real-time protection", True, "Confirm Defender health and real-time protection policy."),
    "firewall_domain_enabled": ("Windows Firewall (Domain)", True, "Enable the Domain firewall profile."),
    "firewall_private_enabled": ("Windows Firewall (Private)", True, "Enable the Private firewall profile."),
    "firewall_public_enabled": ("Windows Firewall (Public)", True, "Enable the Public firewall profile."),
}

def evaluate(snapshot: dict[str, Any]) -> list[dict[str, str]]:
    """Evaluate known boolean checks; missing/invalid values remain UNKNOWN."""
    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot root must be a JSON object")
    checks = snapshot.get("checks", {})
    if not isinstance(checks, dict):
        raise ValueError("'checks' must be a JSON object")
    findings = []
    for key, (title, expected, remediation) in CHECKS.items():
        value = checks.get(key)
        if isinstance(value, bool):
            status, observed = ("PASS" if value is expected else "REVIEW"), str(value).lower()
        else:
            status, observed = "UNKNOWN", "not collected"
        findings.append({"check": key, "title": title, "status": status, "observed": observed,
                         "expected": str(expected).lower(), "recommendation": remediation})
    return findings

def render_text(snapshot: dict[str, Any], findings: list[dict[str, str]]) -> str:
    host = snapshot.get("computer_name") or "unknown-host"
    lines = [f"Windows Endpoint Baseline Audit — {host}", "=" * 54]
    for item in findings:
        lines.append(f"[{item['status']:<7}] {item['title']}: {item['observed']} (expected {item['expected']})")
        if item["status"] != "PASS":
            lines.append(f"          Recommendation: {item['recommendation']}")
    counts = {s: sum(x["status"] == s for x in findings) for s in ("PASS", "REVIEW", "UNKNOWN")}
    lines += ["", f"Summary: {counts['PASS']} PASS | {counts['REVIEW']} REVIEW | {counts['UNKNOWN']} UNKNOWN"]
    return "\n".join(lines)

def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate a Windows endpoint baseline JSON snapshot (offline).")
    parser.add_argument("snapshot", type=Path, help="JSON snapshot exported by collect_windows_baseline.ps1")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8-sig"))
        findings = evaluate(snapshot)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps({"computer_name": snapshot.get("computer_name"), "findings": findings}, indent=2))
    else:
        print(render_text(snapshot, findings))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
