#!/usr/bin/env python3
"""Offline analyzer for Nginx/Apache combined access logs."""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<protocol>HTTP/[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "(?P<referer>[^"]*)" '
    r'"(?P<ua>[^"]*)"\s*$'
)
SUSPICIOUS_PATHS = ("/.env", "/wp-config.php", "/phpmyadmin", "/.git/", "/actuator/")
SCANNER_UA = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster")


@dataclass(frozen=True)
class Record:
    ip: str
    timestamp: str
    method: str
    path: str
    status: int
    user_agent: str


def parse_line(line: str) -> Record | None:
    match = LOG_RE.match(line.rstrip("\r\n"))
    if not match:
        return None
    data = match.groupdict()
    return Record(data["ip"], data["time"], data["method"], data["path"],
                  int(data["status"]), data["ua"])


def analyze(lines: Iterable[str], threshold: int = 5) -> dict:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    records, malformed = [], 0
    for line in lines:
        if not line.strip():
            continue
        record = parse_line(line)
        if record is None:
            malformed += 1
        else:
            records.append(record)

    by_ip = defaultdict(list)
    status_counts = Counter()
    findings = []
    for record in records:
        by_ip[record.ip].append(record)
        status_counts[str(record.status)] += 1
        lowered_path = record.path.lower()
        if any(marker in lowered_path for marker in SUSPICIOUS_PATHS):
            findings.append({"type": "sensitive_path_probe", "ip": record.ip,
                             "path": record.path, "status": record.status,
                             "evidence": "request path matches a common sensitive-file probe"})
        ua = record.user_agent.lower()
        if any(marker in ua for marker in SCANNER_UA):
            findings.append({"type": "scanner_user_agent", "ip": record.ip,
                             "user_agent": record.user_agent,
                             "evidence": "user-agent contains a known scanner name"})

    for ip, entries in sorted(by_ip.items()):
        auth_errors = sum(r.status in (401, 403) for r in entries)
        not_found = sum(r.status == 404 for r in entries)
        if auth_errors >= threshold:
            findings.append({"type": "repeated_auth_errors", "ip": ip, "count": auth_errors,
                             "evidence": f"{auth_errors} responses with status 401/403"})
        if not_found >= threshold:
            findings.append({"type": "repeated_not_found", "ip": ip, "count": not_found,
                             "evidence": f"{not_found} responses with status 404"})
    return {
        "summary": {"parsed_lines": len(records), "malformed_lines": malformed,
                    "unique_clients": len(by_ip), "status_counts": dict(sorted(status_counts.items()))},
        "findings": findings,
        "client_activity": [{"ip": ip, "requests": len(items),
                             "unique_paths": len({r.path for r in items})}
                            for ip, items in sorted(by_ip.items())],
        "limitations": [
            "Detection is heuristic; a finding is not proof of malicious activity.",
            "Only the documented Apache/Nginx combined-log shape is parsed.",
            "Timestamps are preserved as text; no time-window or request-rate inference is performed.",
            "Forwarded client IP headers and proxy trust chains are not interpreted."
        ]
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a local Apache/Nginx combined access log.")
    parser.add_argument("logfile", type=Path, help="Local log file; never contacted or modified")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Minimum 401/403 or 404 responses per IP (default: 5)")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    args = parser.parse_args()
    if not args.logfile.is_file():
        parser.error(f"not a regular file: {args.logfile}")
    try:
        with args.logfile.open("r", encoding="utf-8", errors="replace") as handle:
            result = analyze(handle, args.threshold)
    except OSError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        summary = result["summary"]
        print(f"Parsed: {summary['parsed_lines']} | Malformed: {summary['malformed_lines']} | "
              f"Clients: {summary['unique_clients']}")
        print("Status counts:", summary["status_counts"])
        if not result["findings"]:
            print("No configured heuristic matched.")
        for item in result["findings"]:
            print(f"[{item['type']}] {item['ip']}: {item.get('evidence', '')}")
            if "path" in item:
                print("  path:", item["path"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
