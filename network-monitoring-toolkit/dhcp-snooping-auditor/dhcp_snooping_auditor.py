#!/usr/bin/env python3
"""Offline auditor for normalized switch-port DHCP snooping posture."""
import argparse, csv, json, sys
from pathlib import Path

REQUIRED = {"interface","role","dhcp_snooping","trusted","portfast","bpdu_guard"}
TRUE={"yes","true","1","enabled"}
FALSE={"no","false","0","disabled"}

def flag(value):
    v=value.strip().lower()
    if v in TRUE: return True
    if v in FALSE: return False
    raise ValueError(f"invalid boolean value: {value!r}")

def audit(path):
    findings=[]
    with Path(path).open(newline="", encoding="utf-8-sig") as f:
        reader=csv.DictReader(f)
        if not reader.fieldnames or not REQUIRED.issubset(set(reader.fieldnames)):
            raise ValueError("CSV headers must include: "+", ".join(sorted(REQUIRED)))
        for n,row in enumerate(reader,2):
            iface=row["interface"].strip()
            role=row["role"].strip().lower()
            if not iface or role not in {"access","uplink","trunk"}:
                raise ValueError(f"row {n}: interface required; role must be access, uplink, or trunk")
            snoop, trusted, portfast, bpdu = (flag(row[k]) for k in ("dhcp_snooping","trusted","portfast","bpdu_guard"))
            def add(sev,code,msg): findings.append({"row":n,"interface":iface,"severity":sev,"code":code,"finding":msg})
            if not snoop: add("high","DHCP_SNOOPING_DISABLED","DHCP snooping is disabled for this interface/VLAN scope.")
            if role=="access" and trusted: add("high","TRUSTED_ACCESS_PORT","An access port is marked trusted; rogue DHCP server traffic may be accepted.")
            if role in {"uplink","trunk"} and not trusted: add("medium","UNTRUSTED_UPLINK","An uplink/trunk is untrusted; legitimate DHCP server replies may be dropped.")
            if role=="access" and (not portfast or not bpdu): add("medium","EDGE_STP_GUARD","Access edge lacks PortFast and/or BPDU Guard.")
    return {"source":str(path),"finding_count":len(findings),"findings":findings}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("csv",help="normalized switch-port CSV export")
    p.add_argument("--json",action="store_true",help="emit JSON")
    a=p.parse_args()
    try: result=audit(a.csv)
    except (OSError,ValueError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
    if a.json: print(json.dumps(result,indent=2))
    else:
        print(f"Findings: {result['finding_count']}")
        for x in result["findings"]: print(f"[{x['severity'].upper()}] {x['interface']} {x['code']}: {x['finding']}")
    return 1 if result["finding_count"] else 0
if __name__=="__main__": raise SystemExit(main())
