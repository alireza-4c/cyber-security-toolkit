#!/usr/bin/env python3
"""Offline heuristic auditor for Kubernetes NetworkPolicy JSON exports."""
import argparse, json, sys
from pathlib import Path

def audit(doc):
    items = doc.get("items", []) if doc.get("kind") == "List" else [doc]
    findings = []
    for idx, obj in enumerate(items):
        if obj.get("kind") != "NetworkPolicy":
            continue
        meta = obj.get("metadata") or {}
        spec = obj.get("spec") or {}
        name, ns = meta.get("name", f"policy-{idx+1}"), meta.get("namespace", "default")
        types = spec.get("policyTypes") or (["Ingress"] + (["Egress"] if "egress" in spec else []))
        if spec.get("podSelector") == {}:
            findings.append({"severity":"INFO","policy":name,"namespace":ns,"code":"SELECTS_ALL_PODS","message":"Empty podSelector selects all pods in the namespace."})
        if "Ingress" in types and not spec.get("ingress"):
            findings.append({"severity":"INFO","policy":name,"namespace":ns,"code":"INGRESS_DEFAULT_DENY","message":"Ingress is isolated with no allow rules."})
        if "Egress" in types and not spec.get("egress"):
            findings.append({"severity":"INFO","policy":name,"namespace":ns,"code":"EGRESS_DEFAULT_DENY","message":"Egress is isolated with no allow rules."})
        for direction in ("ingress", "egress"):
            for ridx, rule in enumerate(spec.get(direction, []) or []):
                peers = rule.get("from" if direction == "ingress" else "to")
                if peers is None or peers == [{}]:
                    findings.append({"severity":"HIGH","policy":name,"namespace":ns,"code":"WIDE_OPEN_PEER","message":f"{direction} rule {ridx} has an empty or unrestricted peer selector."})
                for pidx, peer in enumerate(peers or []):
                    if peer == {}:
                        continue
                    if (peer.get("ipBlock") or {}).get("cidr") in ("0.0.0.0/0", "::/0"):
                        findings.append({"severity":"HIGH","policy":name,"namespace":ns,"code":"INTERNET_WIDE_CIDR","message":f"{direction} rule {ridx} peer {pidx} permits an all-address CIDR."})
                ports = rule.get("ports")
                if ports == [] or any(not p.get("port") and not p.get("endPort") for p in (ports or [])):
                    findings.append({"severity":"MEDIUM","policy":name,"namespace":ns,"code":"ALL_PORTS","message":f"{direction} rule {ridx} contains a protocol-only or unrestricted port entry."})
    return findings

def main():
    ap=argparse.ArgumentParser(description="Offline Kubernetes NetworkPolicy JSON auditor")
    ap.add_argument("input",type=Path); ap.add_argument("--json",action="store_true",dest="as_json")
    args=ap.parse_args()
    try:
        data=json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(data,dict): raise ValueError("top-level JSON must be an object")
        findings=audit(data)
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"input error: {exc}",file=sys.stderr); return 2
    if args.as_json: print(json.dumps(findings,indent=2))
    else:
        if not findings: print("No heuristic findings.")
        for f in findings: print(f"[{f['severity']}] {f['namespace']}/{f['policy']} {f['code']}: {f['message']}")
    return 1 if findings else 0
if __name__=="__main__": raise SystemExit(main())
