#!/usr/bin/env python3
"""Offline, read-only triage of getcap -r output."""
import argparse, json, re, sys
from pathlib import Path

RISKY = {
 "cap_setuid": ("high", "Can change process UID; review privilege boundaries."),
 "cap_setgid": ("medium", "Can change process GID; review group privilege boundaries."),
 "cap_sys_admin": ("high", "Broad administrative capability; treat as high risk."),
 "cap_dac_override": ("medium", "Can bypass discretionary file access checks."),
 "cap_dac_read_search": ("medium", "Can bypass file read and directory search checks."),
 "cap_sys_ptrace": ("medium", "Can trace or inspect other processes."),
 "cap_net_admin": ("medium", "Can administer network interfaces, routes, and firewall settings."),
 "cap_net_raw": ("medium", "Can use raw and packet sockets."),
 "cap_sys_module": ("high", "Can load or unload kernel modules."),
 "cap_sys_chroot": ("medium", "Can use chroot; review in combination with other capabilities."),
 "cap_fowner": ("medium", "Can bypass ownership checks for selected file operations."),
 "cap_setfcap": ("high", "Can set file capabilities on executables."),
}
LINE = re.compile(r"^(?P<path>.+?)\s+(?P<caps>cap_[a-z0-9_,=+ep-]+(?:\s+cap_[a-z0-9_,=+ep-]+)*)\s*$", re.I)

def analyze(text):
    findings, parsed, ignored = [], 0, 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = LINE.match(line)
        if not match:
            ignored += 1
            continue
        parsed += 1
        path, caps = match.group("path"), match.group("caps").lower()
        names = set(re.findall(r"cap_[a-z0-9_]+", caps))
        for cap in sorted(names & RISKY.keys()):
            severity, reason = RISKY[cap]
            findings.append({"line": number, "path": path, "capability": cap,
                             "severity": severity, "reason": reason})
    return {"summary": {"parsed_entries": parsed, "findings": len(findings),
                        "ignored_lines": ignored}, "findings": findings}

def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline auditor for getcap output")
    parser.add_argument("input", help="Text file containing output from getcap -r")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    args = parser.parse_args(argv)
    try:
        report = analyze(Path(args.input).read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("File capability audit / ممیزی قابلیت فایل")
        print("Parsed: {parsed_entries} | Findings: {findings} | Ignored: {ignored_lines}".format(**report["summary"]))
        for item in report["findings"]:
            print("[{severity}] {path}: {capability} — {reason}".format(**item))
    return 1 if report["findings"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
