#!/usr/bin/env python3
"""Offline heuristic auditor for normalized Windows Defender Firewall rule exports."""
import argparse, csv, json, sys
from pathlib import Path

FIELDS = ["Name","DisplayName","Enabled","Direction","Action","Profile","LocalAddress","RemoteAddress","Protocol","LocalPort","RemotePort","Program","Service"]

def truth(value):
    return str(value).strip().lower() in {"true","1","yes","enabled"}

def tokens(value):
    return {x.strip().lower() for x in str(value or "").split(",") if x.strip()}

def audit_rows(rows):
    rows=list(rows)
    findings=[]
    for number,row in enumerate(rows, start=2):
        r={k:str(row.get(k,"") or "").strip() for k in FIELDS}
        if not truth(r["Enabled"]) or r["Action"].lower() != "allow":
            continue
        direction=r["Direction"].lower()
        remote=tokens(r["RemoteAddress"])
        ports=tokens(r["LocalPort"])
        profile=tokens(r["Profile"])
        label=r["DisplayName"] or r["Name"] or f"CSV row {number}"
        def add(severity,code,detail):
            findings.append({"row":number,"rule":label,"severity":severity,"code":code,"detail":detail})
        any_remote=not remote or bool(remote & {"any","*","0.0.0.0/0","::/0"})
        if direction=="inbound" and any_remote:
            add("high","INBOUND_ANY_REMOTE","Inbound allow rule accepts any remote address.")
        if direction=="inbound" and (not ports or ports & {"any","*"}):
            add("medium","INBOUND_ANY_LOCAL_PORT","Inbound allow rule does not constrain the local port.")
        if direction=="inbound" and "3389" in ports and any_remote:
            add("critical","RDP_ANY_REMOTE","RDP is allowed from any remote address.")
        if direction=="inbound" and "445" in ports and any_remote:
            add("critical","SMB_ANY_REMOTE","SMB is allowed from any remote address.")
        if direction=="inbound" and (not profile or profile & {"any","all"}):
            add("low","ALL_PROFILES","Rule applies to all or unspecified firewall profiles.")
        if direction=="inbound" and r["Program"].lower() in {"any","*"}:
            add("low","ANY_PROGRAM","Inbound rule is not scoped to a specific program.")
    counts={s:sum(1 for f in findings if f["severity"]==s) for s in ("critical","high","medium","low")}
    return {"summary":{"rules_reviewed":len(rows),"findings":len(findings),"by_severity":counts},"findings":findings}

def load_csv(path):
    with Path(path).open(newline="",encoding="utf-8-sig") as f:
        reader=csv.DictReader(f)
        missing=sorted(set(FIELDS)-set(reader.fieldnames or []))
        if missing: raise ValueError("CSV missing required columns: "+", ".join(missing))
        return list(reader)

def main(argv=None):
    p=argparse.ArgumentParser(description="Offline heuristic audit of a normalized Windows Firewall CSV export.")
    p.add_argument("csv_file",type=Path)
    p.add_argument("--json",action="store_true",help="emit JSON report")
    args=p.parse_args(argv)
    try: rows=load_csv(args.csv_file)
    except (OSError,ValueError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
    report=audit_rows(rows)
    if args.json: print(json.dumps(report,indent=2))
    else:
        print(f"Rules reviewed: {report['summary']['rules_reviewed']} | Findings: {report['summary']['findings']}")
        for f in report["findings"]: print(f"[{f['severity'].upper()}] {f['code']} — {f['rule']}: {f['detail']}")
    return 1 if report["findings"] else 0

if __name__=="__main__": raise SystemExit(main())
