#!/usr/bin/env python3
"""Offline heuristic auditor for textual nftables ruleset exports."""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB", 2375: "Docker API", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch"}

def audit(text: str) -> dict:
    findings = []
    table = chain = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line == "flush ruleset":
            continue
        m = re.match(r"table\\s+(\\S+)\\s+(\\S+)\\s*\\{", line)
        if m:
            table = f"{m.group(1)} {m.group(2)}"; chain = None; line = line[m.end():].strip()
        m = re.match(r"chain\\s+(\\S+)\\s*\\{", line)
        if m: chain = m.group(1); line = line[m.end():].strip()
        ctx = f"{table or 'unknown table'}/{chain or 'unknown chain'}"
        low = line.lower()
        def add(sev, code, msg):
            findings.append({"line": number, "severity": sev, "code": code, "context": ctx, "evidence": line[:240], "message": msg})
        if re.search(r"\\bpolicy\\s+accept\\b", low):
            add("HIGH", "ACCEPT_DEFAULT_POLICY", "Base chain defaults to accept; review whether an explicit deny-by-default policy is required.")
        if re.search(r"\\baccept\\b", low) and re.search(r"\\b(ip|ip6|inet)\\s+saddr\\s+(0\\.0\\.0\\.0/0|::/0)\\b", low):
            add("HIGH", "ANY_SOURCE_ACCEPT", "Rule accepts traffic from any IPv4/IPv6 source; verify service and interface restrictions.")
        if re.search(r"\\btcp\\s+dport\\s+\\{?\\s*(22|23|3389|445|2375|3306|5432|6379|9200)\\b", low):
            ports = sorted({int(x) for x in re.findall(r"\\b(22|23|3389|445|2375|3306|5432|6379|9200)\\b", low)})
            names = ", ".join(f"{p}/{PORTS[p]}" for p in ports)
            if "accept" in low: add("MEDIUM", "SENSITIVE_TCP_PORT_ACCEPT", f"Rule accepts sensitive TCP service port(s): {names}; confirm trusted source ranges.")
        if re.search(r"\\b(iifname|oifname)\\s+\"?\\*", low):
            add("MEDIUM", "WILDCARD_INTERFACE", "Rule uses a wildcard interface selector; confirm the rule is not broader than intended.")
    return {"tool":"nftables-policy-auditor","mode":"offline-read-only","finding_count":len(findings),"findings":findings,
            "limitations":["Line-oriented heuristics do not evaluate full nftables semantics, includes, sets, maps, priorities, or runtime counters.","Findings are review leads, not proof of exposure; inspect the complete ruleset and host context."]}

def main(argv=None):
    p=argparse.ArgumentParser(description="Offline heuristic review of an exported nftables ruleset")
    p.add_argument("ruleset",type=Path,help="Path to text from: nft list ruleset")
    p.add_argument("--json",action="store_true",help="Print JSON")
    args=p.parse_args(argv)
    try: data=args.ruleset.read_text(encoding="utf-8")
    except (OSError,UnicodeError) as exc: print(f"input error: {exc}",file=sys.stderr); return 2
    result=audit(data)
    if args.json: print(json.dumps(result,indent=2))
    else:
        print(f"Findings: {result['finding_count']}")
        for f in result["findings"]: print(f"[{f['severity']}] line {f['line']} {f['code']} ({f['context']}): {f['message']}\\n  {f['evidence']}")
        print("\\nHeuristic output only; validate against the complete live ruleset.")
    return 1 if result["finding_count"] else 0
if __name__ == "__main__": raise SystemExit(main())
