#!/usr/bin/env python3
"""Offline, read-only Linux sysctl baseline auditor."""
import argparse, json, re
from pathlib import Path

RULES = {
 "net.ipv4.ip_forward": ("0", "Disable IPv4 forwarding unless this host is an intentional router.", "HIGH"),
 "net.ipv4.conf.all.accept_redirects": ("0", "Reject ICMP redirects on all interfaces.", "MEDIUM"),
 "net.ipv4.conf.default.accept_redirects": ("0", "Reject ICMP redirects on newly created interfaces.", "MEDIUM"),
 "net.ipv4.conf.all.send_redirects": ("0", "Do not send ICMP redirects unless explicitly required.", "MEDIUM"),
 "net.ipv4.conf.default.rp_filter": ("1", "Enable reverse-path filtering by default; assess asymmetric routing first.", "MEDIUM"),
 "net.ipv4.tcp_syncookies": ("1", "Enable SYN cookies as a resilience control.", "MEDIUM"),
 "kernel.dmesg_restrict": ("1", "Restrict access to kernel logs.", "MEDIUM"),
 "kernel.kptr_restrict": ("2", "Restrict exposure of kernel pointer addresses.", "MEDIUM"),
 "kernel.yama.ptrace_scope": ("1", "Restrict process tracing to reduce cross-process inspection.", "MEDIUM"),
 "fs.suid_dumpable": ("0", "Prevent core dumps from setuid processes.", "HIGH"),
}
ASSIGN = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*([^\s#]+)")
def parse_config(path):
    values, errors = {}, []
    for no, line in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s=line.strip()
        if not s or s.startswith(("#",";")): continue
        m=ASSIGN.match(line)
        if m: values[m.group(1)] = {"value":m.group(2),"line":no}
        elif "=" in s: errors.append({"line":no,"message":"Unrecognized assignment"})
    return values, errors
def audit(path):
    values, errors=parse_config(path); findings=[]
    for key,(expected,reason,severity) in RULES.items():
        item=values.get(key)
        if item is None:
            findings.append({"key":key,"status":"MISSING","severity":severity,"expected":expected,"reason":reason})
        elif item["value"] != expected:
            findings.append({"key":key,"status":"MISMATCH","actual":item["value"],"line":item["line"],"severity":severity,"expected":expected,"reason":reason})
    return {"source":Path(path).name,"checked_controls":len(RULES),"findings":findings,"parse_warnings":errors,"note":"Static single-file review only; not the effective runtime sysctl state."}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("config",help="Local sysctl.conf-style file")
    p.add_argument("--json",action="store_true",help="Emit JSON")
    a=p.parse_args()
    try: result=audit(a.config)
    except OSError as e: p.error(str(e))
    if a.json: print(json.dumps(result,indent=2))
    else:
        print(f"Sysctl baseline audit: {result['source']} ({result['checked_controls']} controls)")
        for f in result["findings"]: print(f"[{f['severity']}] {f['status']} {f['key']}: expected {f['expected']}")
        for w in result["parse_warnings"]: print(f"[WARN] line {w['line']}: {w['message']}")
        print(f"Findings: {len(result['findings'])}; warnings: {len(result['parse_warnings'])}")
    return 1 if result["findings"] or result["parse_warnings"] else 0
if __name__=="__main__": raise SystemExit(main())
