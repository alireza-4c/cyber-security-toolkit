#!/usr/bin/env python3
"""Offline, read-only auditor for normalized Windows scheduled-task exports."""
import argparse, json, sys
from pathlib import Path

RISKY = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}

def audit(document):
    if not isinstance(document, dict) or not isinstance(document.get("tasks"), list):
        raise ValueError("input must be an object containing a 'tasks' array")
    findings = []
    for index, task in enumerate(document["tasks"]):
        if not isinstance(task, dict):
            raise ValueError(f"tasks[{index}] must be an object")
        name = str(task.get("name") or f"<unnamed-{index}>")
        enabled = task.get("enabled", False)
        if not isinstance(enabled, bool):
            raise ValueError(f"task {name}: enabled must be boolean")
        if not enabled:
            continue
        actions = task.get("actions", [])
        if not isinstance(actions, list):
            raise ValueError(f"task {name}: actions must be an array")
        for action in actions:
            if not isinstance(action, dict):
                raise ValueError(f"task {name}: each action must be an object")
            command = str(action.get("command", "")).strip()
            exe = Path(command.replace("\\\\", "/").replace("\\\\", "/")).name.lower()
            args = str(action.get("arguments", ""))
            if exe in RISKY:
                findings.append({"severity":"medium","task":name,"rule":"SCRIPT_OR_LOLBIN_ACTION","detail":f"Enabled task launches {exe}; review command and arguments."})
            if any(token in (command + " " + args).lower() for token in ("http://", "https://", "\\\\\\\\")):
                findings.append({"severity":"medium","task":name,"rule":"REMOTE_OR_NETWORK_REFERENCE","detail":"Enabled task references a URL or UNC path; verify origin and integrity."})
            if "-encodedcommand" in args.lower() or "-enc " in args.lower():
                findings.append({"severity":"high","task":name,"rule":"ENCODED_POWERSHELL_ARGUMENT","detail":"Enabled task contains an encoded PowerShell argument; review it offline."})
        principal = str(task.get("principal", "")).upper()
        if principal in {"SYSTEM", "S-1-5-18"} and any(Path(str(a.get("command","")).replace("\\\\","/")).name.lower() in {"powershell.exe","pwsh.exe","cmd.exe"} for a in actions):
            findings.append({"severity":"medium","task":name,"rule":"HIGH_PRIVILEGE_SCRIPT_TASK","detail":"Enabled script-capable task runs as SYSTEM; verify necessity and task/file ACLs."})
    return {"tasks_reviewed":len(document["tasks"]),"finding_count":len(findings),"findings":findings}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input",type=Path,help="normalized JSON export; no live system access")
    parser.add_argument("--json",action="store_true",help="emit JSON")
    args=parser.parse_args(argv)
    try:
        result=audit(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"error: {exc}",file=sys.stderr); return 2
    if args.json: print(json.dumps(result,indent=2))
    else:
        print(f"Tasks reviewed: {result['tasks_reviewed']} | Findings: {result['finding_count']}")
        for item in result["findings"]: print(f"[{item['severity'].upper()}] {item['task']}: {item['rule']} — {item['detail']}")
    return 1 if result["finding_count"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
