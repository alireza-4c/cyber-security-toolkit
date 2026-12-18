#!/usr/bin/env python3
"""Offline SSH authentication log triage for authorized defensive use."""
import argparse, json, re
from collections import Counter
from pathlib import Path

FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\\d+)")
INVALID = re.compile(r"Invalid user (?P<user>\\S+) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\\d+)")

def analyze(text, threshold=5):
    failures, successes, invalids = Counter(), Counter(), Counter()
    events = []
    for line_no, line in enumerate(text.splitlines(), 1):
        m = FAILED.search(line)
        if m:
            ip, user = m.group("ip"), m.group("user")
            failures[ip] += 1
            events.append({"line": line_no, "type": "failed_auth", "source_ip": ip, "user": user})
            continue
        m = INVALID.search(line)
        if m:
            ip, user = m.group("ip"), m.group("user")
            invalids[ip] += 1
            events.append({"line": line_no, "type": "invalid_user", "source_ip": ip, "user": user})
            continue
        m = ACCEPTED.search(line)
        if m:
            ip, user = m.group("ip"), m.group("user")
            successes[ip] += 1
            events.append({"line": line_no, "type": "accepted_auth", "source_ip": ip, "user": user})
    findings = []
    for ip, count in sorted(failures.items()):
        if count >= threshold:
            findings.append({"severity": "medium", "type": "repeated_failed_auth", "source_ip": ip, "count": count, "message": f"{count} failed authentication events from one source"})
    for ip, count in sorted(invalids.items()):
        if count >= threshold:
            findings.append({"severity": "low", "type": "invalid_username_probing", "source_ip": ip, "count": count, "message": f"{count} invalid-user events from one source"})
    for ip in sorted(set(failures) & set(successes)):
        findings.append({"severity": "high", "type": "failure_then_success_same_source", "source_ip": ip, "failed": failures[ip], "accepted": successes[ip], "message": "Failed and accepted authentication events share a source IP; validate chronology and context"})
    return {"summary": {"lines": len(text.splitlines()), "failed_auth": sum(failures.values()), "accepted_auth": sum(successes.values()), "invalid_user": sum(invalids.values())}, "findings": findings, "events": events}

def main():
    p = argparse.ArgumentParser(description="Offline SSH auth log triage (no network access).")
    p.add_argument("logfile", type=Path)
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    if args.threshold < 1:
        p.error("--threshold must be >= 1")
    try:
        report = analyze(args.logfile.read_text(encoding="utf-8", errors="replace"), args.threshold)
    except OSError as exc:
        p.error(str(exc))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"Lines: {s['lines']} | Failed: {s['failed_auth']} | Accepted: {s['accepted_auth']} | Invalid user: {s['invalid_user']}")
        if not report["findings"]:
            print("No configured heuristic triggered.")
        for f in report["findings"]:
            print(f"[{f['severity'].upper()}] {f['type']} {f['source_ip']}: {f['message']}")

if __name__ == "__main__":
    main()
