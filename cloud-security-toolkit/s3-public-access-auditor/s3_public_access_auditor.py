#!/usr/bin/env python3
"""Offline, read-only auditor for exported S3 bucket policy/access-block JSON."""
import argparse, json, sys
from pathlib import Path
BLOCK_KEYS=("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")
SENSITIVE={"s3:GetObject","s3:PutObject","s3:DeleteObject","s3:ListBucket","s3:*","*"}
def _statements(policy):
    value=policy.get("Statement",[])
    return value if isinstance(value,list) else [value]
def audit(document):
    findings=[]
    policy=document.get("Policy",{})
    if isinstance(policy,str): policy=json.loads(policy)
    if policy:
        for index,st in enumerate(_statements(policy),1):
            if not isinstance(st,dict) or st.get("Effect")!="Allow": continue
            principal=st.get("Principal")
            public=principal=="*" or (isinstance(principal,dict) and any(v=="*" or (isinstance(v,list) and "*" in v) for v in principal.values()))
            if not public: continue
            actions=st.get("Action",[])
            actions=[actions] if isinstance(actions,str) else actions
            risky=sorted(set(a for a in actions if isinstance(a,str)) & SENSITIVE)
            if any(isinstance(a,str) and a.endswith(":*") for a in actions): risky.append("service-wide wildcard")
            if risky: findings.append({"severity":"HIGH","code":"PUBLIC_POLICY_ALLOW","message":f"Statement {index} grants a public principal sensitive S3 actions: {', '.join(risky)}"})
            else: findings.append({"severity":"REVIEW","code":"PUBLIC_POLICY_ALLOW_REVIEW","message":f"Statement {index} grants some action to a public principal; inspect action scope manually."})
    block=document.get("PublicAccessBlockConfiguration",{})
    if block:
        for key in BLOCK_KEYS:
            if block.get(key) is not True: findings.append({"severity":"MEDIUM","code":"PUBLIC_ACCESS_BLOCK_DISABLED","message":f"{key} is not explicitly true."})
    else: findings.append({"severity":"REVIEW","code":"PUBLIC_ACCESS_BLOCK_MISSING","message":"Public access block configuration is absent from the supplied export."})
    return {"finding_count":len(findings),"findings":findings,"status":"REVIEW_REQUIRED" if findings else "NO_FINDINGS_IN_SUPPLIED_DATA"}
def main(argv=None):
    p=argparse.ArgumentParser(description="Offline S3 public-access configuration auditor")
    p.add_argument("input",type=Path,help="Local JSON export; no AWS API calls are made")
    p.add_argument("--json",action="store_true",help="Emit machine-readable JSON")
    a=p.parse_args(argv)
    try:
        data=json.loads(a.input.read_text(encoding="utf-8"))
        if not isinstance(data,dict): raise ValueError("Top-level JSON value must be an object")
        result=audit(data)
    except (OSError,json.JSONDecodeError,ValueError) as exc:
        print(f"Input error: {exc}",file=sys.stderr); return 2
    if a.json: print(json.dumps(result,indent=2))
    else:
        print(result["status"])
        for f in result["findings"]: print(f"[{f['severity']}] {f['code']}: {f['message']}")
        print(f"Findings: {result['finding_count']}")
    return 1 if result["findings"] else 0
if __name__=="__main__": raise SystemExit(main())
