#!/usr/bin/env python3
"""Offline heuristic auditor for GitHub Actions workflow YAML text."""
import argparse, json, re, sys
from pathlib import Path
RULES = [
 ("DANGEROUS_TRIGGER", re.compile(r'^\s*pull_request_target\s*:', re.M), "high", "pull_request_target requires careful trust-boundary review"),
 ("WRITE_ALL_PERMISSIONS", re.compile(r'^\s*permissions\s*:\s*write-all\s*$', re.M|re.I), "high", "Workflow grants write-all token permissions"),
 ("UNPINNED_ACTION", re.compile(r'^\s*-\s+uses:\s*[^\s]+@(?![0-9a-fA-F]{40}\b)[^\s#]+', re.M), "medium", "Action reference is not pinned to a full commit SHA"),
 ("PERSISTENT_CREDENTIALS", re.compile(r'^\s*persist-credentials\s*:\s*true\s*$', re.M|re.I), "medium", "Checkout persists Git credentials in the worktree"),
 ("UNTRUSTED_EXPRESSION_IN_RUN", re.compile(r'^\s*run:\s*.*\$\{\{\s*github\.event\.(?:issue|comment|pull_request)\.', re.M), "high", "Untrusted event data appears directly in a run command; use environment variables and validation"),
]
def audit(text):
 findings=[]
 for rule, pattern, severity, message in RULES:
  for m in pattern.finditer(text):
   findings.append({"rule":rule,"severity":severity,"line":text.count("\n",0,m.start())+1,"message":message})
 if not re.search(r'^\s*permissions\s*:',text,re.M):
  findings.append({"rule":"MISSING_EXPLICIT_PERMISSIONS","severity":"medium","line":1,"message":"No permissions declaration was detected; review effective token scope"})
 findings.sort(key=lambda x:(x["line"],x["rule"]))
 return {"findings":findings,"summary":{"high":sum(x["severity"]=="high" for x in findings),"medium":sum(x["severity"]=="medium" for x in findings),"total":len(findings)}}
def main():
 p=argparse.ArgumentParser(description=__doc__); p.add_argument("workflow",type=Path); p.add_argument("--json",action="store_true",dest="as_json"); a=p.parse_args()
 try: result=audit(a.workflow.read_text(encoding="utf-8"))
 except (OSError,UnicodeError) as e: print(f"input error: {e}",file=sys.stderr); return 2
 if a.as_json: print(json.dumps(result,indent=2))
 else:
  print(f"Findings: {result['summary']['total']} (high={result['summary']['high']}, medium={result['summary']['medium']})")
  for f in result["findings"]: print(f"[{f['severity'].upper()}] line {f['line']} {f['rule']}: {f['message']}")
 return 1 if result["findings"] else 0
if __name__=="__main__": raise SystemExit(main())
