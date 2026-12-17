#!/usr/bin/env python3
"""Offline heuristic triage for normalized Zeek conn.log CSV exports."""
import argparse, csv, json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
REQUIRED={"ts","id.orig_h","id.resp_h","id.resp_p","proto","conn_state"}
def parse_time(value):
    try: return datetime.fromtimestamp(float(value))
    except (ValueError,TypeError,OverflowError,OSError): return datetime.fromisoformat(value.replace("Z","+00:00"))
def analyze(path,fanout_threshold=20,port_threshold=15,beacon_min=5,jitter=3.0):
    with open(path,newline="",encoding="utf-8-sig") as handle:
        reader=csv.DictReader(handle); missing=REQUIRED-set(reader.fieldnames or [])
        if missing: raise ValueError("Missing required columns: "+", ".join(sorted(missing)))
        rows=list(reader)
    hosts=defaultdict(set); ports=defaultdict(set); sessions=defaultdict(list)
    for line,row in enumerate(rows,start=2):
        src,dst=row["id.orig_h"].strip(),row["id.resp_h"].strip()
        if not src or not dst: raise ValueError(f"Line {line}: empty source or destination address")
        try:
            port=int(row["id.resp_p"])
            if not 0<=port<=65535: raise ValueError
        except ValueError: raise ValueError(f"Line {line}: invalid destination port")
        hosts[src].add(dst); ports[src].add(port); key=(src,dst,port,row["proto"].lower())
        try: sessions[key].append(parse_time(row["ts"]))
        except (ValueError,TypeError,OverflowError): raise ValueError(f"Line {line}: invalid timestamp")
    findings=[]
    for src,dests in sorted(hosts.items()):
        if len(dests)>=fanout_threshold: findings.append({"type":"destination_fanout","source":src,"count":len(dests),"severity":"medium","evidence":"Unique destination IPs observed in the input window"})
    for src,dports in sorted(ports.items()):
        if len(dports)>=port_threshold: findings.append({"type":"port_fanout","source":src,"count":len(dports),"severity":"medium","evidence":"Unique destination ports observed across all destinations"})
    for (src,dst,port,proto),times in sorted(sessions.items()):
        if len(times)<beacon_min: continue
        ordered=sorted(times); intervals=[(b-a).total_seconds() for a,b in zip(ordered,ordered[1:])]
        if not intervals or min(intervals)<=0: continue
        mean=sum(intervals)/len(intervals)
        if max(abs(x-mean) for x in intervals)<=jitter:
            findings.append({"type":"regular_interval","source":src,"destination":dst,"destination_port":port,"protocol":proto,"connections":len(times),"mean_interval_seconds":round(mean,2),"severity":"low","evidence":"Repeated sessions with low interval variation; not proof of C2"})
    return {"input_rows":len(rows),"findings":findings,"thresholds":{"destination_fanout":fanout_threshold,"port_fanout":port_threshold,"beacon_min_connections":beacon_min,"beacon_interval_jitter_seconds":jitter},"note":"Heuristic triage only; validate against topology, workload, and a wider time window."}
def main():
    p=argparse.ArgumentParser(description="Offline Zeek connection-log triage")
    p.add_argument("csv_file",type=Path,help="Normalized Zeek conn.log CSV export")
    p.add_argument("--fanout",type=int,default=20); p.add_argument("--ports",type=int,default=15)
    p.add_argument("--beacon-min",type=int,default=5); p.add_argument("--jitter",type=float,default=3.0)
    p.add_argument("--json",action="store_true"); a=p.parse_args()
    if min(a.fanout,a.ports,a.beacon_min)<1 or a.jitter<0: p.error("thresholds must be positive (jitter may be zero)")
    try: report=analyze(a.csv_file,a.fanout,a.ports,a.beacon_min,a.jitter)
    except (OSError,ValueError) as exc: p.exit(2,f"Input error: {exc}\n")
    if a.json: print(json.dumps(report,indent=2))
    else:
        print(f"Analyzed {report['input_rows']} rows; {len(report['findings'])} finding(s)")
        for item in report["findings"]: print("- "+json.dumps(item,ensure_ascii=False))
        print(report["note"])
    raise SystemExit(1 if report["findings"] else 0)
if __name__=="__main__": main()
