#!/usr/bin/env python3
"""Offline, read-only static checks for selected Linux auditd rules."""
import argparse, json, shlex, sys
from dataclasses import asdict, dataclass
from pathlib import Path

@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str

WATCHES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config")

def parse_rules(text):
    rules = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            tokens = [line.strip()]
        if tokens:
            rules.append(tokens)
    return rules

def option_values(tokens, option):
    values = set()
    for i, token in enumerate(tokens):
        if token == option and i + 1 < len(tokens):
            values.update(x for x in tokens[i + 1].split(",") if x)
        elif token.startswith(option + "="):
            values.update(x for x in token.split("=", 1)[1].split(",") if x)
    return values

def watch_permissions(tokens, path):
    watched, perms = None, set()
    for i, token in enumerate(tokens):
        if token == "-w" and i + 1 < len(tokens):
            watched = tokens[i + 1]
        elif token.startswith("-w="):
            watched = token.split("=", 1)[1]
        elif token == "-p" and i + 1 < len(tokens):
            perms.update(tokens[i + 1].replace(",", ""))
        elif token.startswith("-p="):
            perms.update(token.split("=", 1)[1].replace(",", ""))
    return perms if watched == path else set()

def audit(text):
    rules = parse_rules(text)
    findings = []
    def add(rule_id, severity, title, detail, remediation):
        findings.append(Finding(rule_id, severity, title, detail, remediation))
    for path in WATCHES:
        if not any({"w", "a"}.issubset(watch_permissions(r, path)) for r in rules):
            add("watch:" + path, "HIGH", "Missing audit watch: " + path,
                "No parsed watch includes both write and attribute-change permissions.",
                "Add: -w " + path + " -p wa -k identity")
    exec_ok = any("execve" in option_values(r, "-S") and any(x.startswith("arch=") for x in r) for r in rules)
    if not exec_ok:
        add("syscall:execve", "MEDIUM", "No architecture-qualified execve rule",
            "No recognizable execve syscall rule with an architecture filter was found.",
            "Add architecture-appropriate execve rules for supported system architectures.")
    time_calls = {"adjtimex", "settimeofday", "clock_settime"}
    if not any(time_calls.issubset(option_values(r, "-S")) for r in rules):
        add("syscall:time-change", "MEDIUM", "Time-change syscall coverage is incomplete",
            "No parsed rule covers adjtimex, settimeofday, and clock_settime together.",
            "Review distribution guidance and add audit rules for time-adjustment syscalls.")
    if not any("-e=2" in r or "--enable=2" in r or ("-e" in r and r.index("-e") + 1 < len(r) and r[r.index("-e") + 1] == "2") for r in rules):
        add("control:immutable", "LOW", "Immutable mode is not explicitly configured",
            "No immutable-mode directive was found in the supplied text.",
            "Consider -e 2 at the end of the validated persistent ruleset.")
    return {"summary": {"rules_parsed": len(rules), "findings": len(findings),
        "high": sum(f.severity == "HIGH" for f in findings),
        "medium": sum(f.severity == "MEDIUM" for f in findings),
        "low": sum(f.severity == "LOW" for f in findings),
        "status": "REVIEW_REQUIRED" if findings else "NO_GAPS_DETECTED"},
        "findings": [asdict(f) for f in findings],
        "scope": "Offline static review of one supplied ruleset; not proof of effective kernel audit state."}

def main(argv=None):
    p = argparse.ArgumentParser(description="Offline auditd ruleset baseline auditor")
    p.add_argument("rules_file", type=Path)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true")
    a = p.parse_args(argv)
    try:
        result = audit(a.rules_file.read_text(encoding="utf-8"))
    except OSError as exc:
        print("error: " + str(exc), file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        s = result["summary"]
        print("Status: {} | Rules: {} | Findings: {}".format(s["status"], s["rules_parsed"], s["findings"]))
        for f in result["findings"]:
            print("[{}] {}\n  {}\n  Remediation: {}".format(f["severity"], f["title"], f["detail"], f["remediation"]))
        if not result["findings"]:
            print("No configured baseline gaps detected.")
        print("\nScope: " + result["scope"])
    return 1 if a.fail_on_findings and result["findings"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
