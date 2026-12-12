#!/usr/bin/env python3
"""Offline, heuristic AWS IAM policy JSON auditor. No AWS credentials or API calls."""
import argparse
import json
import sys
from pathlib import Path

def as_list(value):
    if isinstance(value, str): return [value]
    if isinstance(value, list) and all(isinstance(x, str) for x in value): return value
    raise ValueError("Policy Action/Resource/Principal values must be strings or lists of strings")

def audit_statement(stmt, index):
    if not isinstance(stmt, dict): raise ValueError(f"Statement {index}: expected object")
    findings=[]
    effect=stmt.get("Effect")
    if effect not in ("Allow","Deny"):
        findings.append(("ERROR","INVALID_EFFECT","Effect must be Allow or Deny"))
    if "NotAction" in stmt or "NotResource" in stmt:
        findings.append(("WARN","NEGATED_MATCH","NotAction/NotResource requires careful scope review"))
    if effect == "Allow":
        if "Action" in stmt:
            actions=as_list(stmt["Action"])
            if "*" in actions:
                findings.append(("CRITICAL","WILDCARD_ACTION","Allow statement grants Action '*'; review for administrator-equivalent access"))
            elif any(a.endswith(":*") for a in actions):
                findings.append(("HIGH","SERVICE_WILDCARD_ACTION","Allow statement grants all actions for at least one service"))
        if "Resource" in stmt:
            resources=as_list(stmt["Resource"])
            if "*" in resources:
                findings.append(("HIGH","WILDCARD_RESOURCE","Allow statement applies to Resource '*'"))
        if "Principal" in stmt:
            p=stmt["Principal"]
            if p == "*" or (isinstance(p,dict) and any("*" in as_list(v) for v in p.values())):
                findings.append(("CRITICAL","PUBLIC_PRINCIPAL","Allow statement has a wildcard principal; verify trust and conditions"))
    return [{"statement":index,"severity":s,"code":c,"message":m} for s,c,m in findings]

def audit(policy):
    if not isinstance(policy,dict): raise ValueError("Top-level policy must be a JSON object")
    if "Statement" not in policy: raise ValueError("Missing Statement")
    statements=policy["Statement"]
    if isinstance(statements,dict): statements=[statements]
    if not isinstance(statements,list): raise ValueError("Statement must be an object or array")
    findings=[]
    for i,stmt in enumerate(statements,1): findings.extend(audit_statement(stmt,i))
    return {"statement_count":len(statements),"finding_count":len(findings),"findings":findings}

def main():
    parser=argparse.ArgumentParser(description="Offline heuristic auditor for AWS IAM policy JSON")
    parser.add_argument("policy",type=Path,help="Local IAM policy JSON file")
    parser.add_argument("--json",action="store_true",help="Print machine-readable JSON")
    args=parser.parse_args()
    try:
        result=audit(json.loads(args.policy.read_text(encoding="utf-8")))
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"error: {exc}",file=sys.stderr); return 2
    if args.json: print(json.dumps(result,indent=2))
    else:
        print(f"Statements: {result['statement_count']} | Findings: {result['finding_count']}")
        for f in result["findings"]:
            print(f"[{f['severity']}] statement {f['statement']}: {f['code']} — {f['message']}")
        if not result["findings"]: print("No configured heuristic triggered.")
    return 1 if any(f["severity"] in ("CRITICAL","HIGH","ERROR") for f in result["findings"]) else 0
if __name__=="__main__": raise SystemExit(main())
