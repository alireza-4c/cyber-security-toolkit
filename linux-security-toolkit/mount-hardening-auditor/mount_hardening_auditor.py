#!/usr/bin/env python3
"""Offline auditor for findmnt JSON exports. Read-only; no system calls."""
import argparse
import json
import sys
from pathlib import Path

PROTECTED = {
    "/tmp": {"nodev", "nosuid", "noexec"},
    "/var/tmp": {"nodev", "nosuid", "noexec"},
    "/dev/shm": {"nodev", "nosuid", "noexec"},
}

def audit(data):
    if isinstance(data, dict) and "filesystems" in data:
        mounts = data["filesystems"]
    elif isinstance(data, list):
        mounts = data
    else:
        raise ValueError("expected findmnt JSON object with 'filesystems' or a mount list")
    if not isinstance(mounts, list):
        raise ValueError("filesystems must be a list")
    findings = []
    for index, item in enumerate(mounts):
        if not isinstance(item, dict):
            raise ValueError(f"mount entry {index} must be an object")
        target, options = item.get("target"), item.get("options", "")
        if not isinstance(target, str) or not target.startswith("/"):
            raise ValueError(f"mount entry {index} has an invalid target")
        if isinstance(options, list):
            option_set = {str(x).strip() for x in options}
        elif isinstance(options, str):
            option_set = {x.strip() for x in options.split(",") if x.strip()}
        else:
            raise ValueError(f"mount entry {index} options must be a string or list")
        for option in sorted(PROTECTED.get(target, set()) - option_set):
            findings.append({"severity":"MEDIUM","target":target,"check":f"missing-{option}",
                             "message":f"{target} does not declare {option}"})
        if target == "/" and "ro" not in option_set:
            findings.append({"severity":"INFO","target":target,"check":"root-read-write",
                             "message":"Root filesystem is mounted read-write; verify this matches operational requirements"})
    return {"mounts_checked":len(mounts),"findings":findings}

def main(argv=None):
    parser=argparse.ArgumentParser(description="Offline Linux mount-option hardening auditor")
    parser.add_argument("input",help="findmnt --json export")
    parser.add_argument("--json",action="store_true",help="emit JSON report")
    args=parser.parse_args(argv)
    try:
        report=audit(json.loads(Path(args.input).read_text(encoding="utf-8")))
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"error: {exc}",file=sys.stderr); return 2
    if args.json:
        print(json.dumps(report,indent=2))
    else:
        print(f"Mounts checked: {report['mounts_checked']}")
        if not report["findings"]: print("No selected mount-option gaps found.")
        for item in report["findings"]:
            print(f"[{item['severity']}] {item['target']}: {item['message']}")
    return 1 if report["findings"] else 0

if __name__=="__main__":
    raise SystemExit(main())
