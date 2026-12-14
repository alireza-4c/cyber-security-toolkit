#!/usr/bin/env python3
"""Read-only, offline static checks for a single systemd service unit."""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

RISKY_CAPABILITIES = {"CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE"}
FALSE_VALUES = {"no", "false", "0", "off"}

def parse_unit(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")): continue
        match = re.fullmatch(r"\[([^\]]+)\]", line)
        if match:
            current = match.group(1); sections.setdefault(current, {}); continue
        if current is None or "=" not in line: continue
        key, value = line.split("=", 1)
        sections[current][key.strip()] = value.strip()
    return sections

def audit_unit(text: str) -> list[dict[str, str]]:
    sections = parse_unit(text); service = sections.get("Service", {})
    findings: list[dict[str, str]] = []
    def add(severity: str, rule: str, message: str) -> None:
        findings.append({"severity": severity, "rule": rule, "message": message})
    if not sections:
        add("ERROR", "UNIT_PARSE_EMPTY", "No systemd sections were parsed."); return findings
    if "Service" not in sections:
        add("ERROR", "SERVICE_SECTION_MISSING", "No [Service] section was found."); return findings
    user = service.get("User", "").strip()
    if not user: add("HIGH", "SERVICE_USER_UNSET", "User is unset; system services normally run as root by default.")
    elif user == "root": add("HIGH", "SERVICE_RUNS_AS_ROOT", "Service explicitly runs as root; use a dedicated unprivileged account where possible.")
    checks = [
        ("NoNewPrivileges", "NO_NEW_PRIVILEGES_DISABLED", "NoNewPrivileges is not enabled."),
        ("PrivateTmp", "PRIVATE_TMP_DISABLED", "PrivateTmp is not enabled."),
        ("ProtectSystem", "PROTECT_SYSTEM_WEAK", "ProtectSystem is unset or set to a weak value."),
        ("ProtectHome", "PROTECT_HOME_WEAK", "ProtectHome is unset or set to a weak value."),
    ]
    for key, rule, message in checks:
        value = service.get(key, "").lower()
        weak = value in FALSE_VALUES or (key == "ProtectSystem" and value not in {"strict", "full", "yes"})
        if weak: add("MEDIUM", rule, message)
    caps = service.get("CapabilityBoundingSet", "")
    present = sorted(set(re.findall(r"CAP_[A-Z0-9_]+", caps.upper())) & RISKY_CAPABILITIES)
    if present: add("HIGH", "BROAD_CAPABILITY_BOUND", "CapabilityBoundingSet includes powerful capabilities: " + ", ".join(present))
    ambient = service.get("AmbientCapabilities", "")
    if ambient and ambient.strip().lower() not in FALSE_VALUES:
        add("MEDIUM", "AMBIENT_CAPABILITIES_SET", "AmbientCapabilities grants capabilities to the service; review necessity.")
    if re.search(r"(?:^|\s)(?:/bin/)?(?:ba)?sh\s+-c(?:\s|$)", service.get("ExecStart", "")):
        add("MEDIUM", "SHELL_EXEC_START", "ExecStart invokes a shell; review quoting and avoid shell evaluation where possible.")
    return findings

def main() -> int:
    parser = argparse.ArgumentParser(description="Offline static audit of one systemd service unit.")
    parser.add_argument("unit_file", type=Path, help="Path to a local .service file")
    parser.add_argument("--json", action="store_true", help="Emit JSON findings")
    args = parser.parse_args()
    try: text = args.unit_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"error: cannot read unit file: {exc}", file=sys.stderr); return 2
    findings = audit_unit(text)
    if args.json: print(json.dumps({"file": str(args.unit_file), "findings": findings}, indent=2))
    else:
        print(f"Systemd unit audit: {args.unit_file}")
        if not findings: print("No configured issues detected by this limited rule set.")
        for item in findings: print(f"[{item['severity']}] {item['rule']}: {item['message']}")
    return 1 if any(x["severity"] in {"HIGH", "ERROR"} for x in findings) else 0

if __name__ == "__main__": raise SystemExit(main())
