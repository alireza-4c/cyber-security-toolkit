#!/usr/bin/env python3
"""Read-only heuristic auditor for sudoers text files."""
from __future__ import annotations
import argparse, json, re
from pathlib import Path

def audit_text(text: str) -> list[dict[str,str]]:
    findings=[]
    for number, raw in enumerate(text.splitlines(),1):
        line=raw.strip()
        if not line or line.startswith("#"):
            continue
        clean=re.split(r"\s+#", line, maxsplit=1)[0].strip()
        upper=clean.upper()
        if re.search(r"\bNOPASSWD\s*:", upper):
            findings.append({"severity":"HIGH","line":str(number),"rule":"NOPASSWD","message":"Command specification disables password authentication."})
        if re.match(r"^DEFAULTS(?:\s*:[^\s]+)?\s+.*!AUTHENTICATE\b", upper):
            findings.append({"severity":"HIGH","line":str(number),"rule":"!authenticate","message":"Defaults disables sudo authentication for the matching scope."})
        if re.search(r"=\s*\(\s*ALL(?:\s*:\s*ALL)?\s*\)\s+ALL(?:\s|$)", upper):
            findings.append({"severity":"HIGH","line":str(number),"rule":"unrestricted-admin","message":"Rule appears to grant unrestricted commands as any runas user."})
        if re.search(r"=\s*\([^)]*\)\s*[^#]*\*", clean):
            findings.append({"severity":"MEDIUM","line":str(number),"rule":"command-wildcard","message":"Wildcard appears in a command specification; review argument matching and scope."})
    return findings

def main() -> int:
    parser=argparse.ArgumentParser(description="Heuristically audit a local sudoers text file; does not modify it.")
    parser.add_argument("input",type=Path)
    args=parser.parse_args()
    try:
        findings=audit_text(args.input.read_text(encoding="utf-8"))
    except OSError as exc:
        parser.exit(2,f"error: {exc}\n")
    print(json.dumps({"findings":findings,"count":len(findings)},indent=2))
    return 1 if findings else 0

if __name__=="__main__":
    raise SystemExit(main())
