#!/usr/bin/env python3
"""Offline heuristic auditor for AWS DescribeSecurityGroups JSON exports."""
from __future__ import annotations
import argparse
import ipaddress
import json
import sys
from pathlib import Path

SENSITIVE_PORTS = {22, 23, 3389, 5985, 5986, 3306, 5432, 6379, 27017, 9200, 5601, 11211}

def _public_cidrs(permission):
    found = []
    for item in permission.get("IpRanges", []) or []:
        cidr = item.get("CidrIp")
        if cidr:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if not net.is_private and not net.is_loopback and not net.is_link_local:
                    found.append((str(net), 4))
            except ValueError:
                found.append((str(cidr), 4))
    for item in permission.get("Ipv6Ranges", []) or []:
        cidr = item.get("CidrIpv6")
        if cidr:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if not net.is_private and not net.is_loopback and not net.is_link_local:
                    found.append((str(net), 6))
            except ValueError:
                found.append((str(cidr), 6))
    return found

def audit(document):
    groups = document.get("SecurityGroups")
    if not isinstance(groups, list):
        raise ValueError("Expected AWS DescribeSecurityGroups JSON with a SecurityGroups array")
    findings = []
    for group in groups:
        gid = group.get("GroupId", "unknown-group")
        for index, permission in enumerate(group.get("IpPermissions", []) or [], 1):
            sources = _public_cidrs(permission)
            if not sources:
                continue
            proto = str(permission.get("IpProtocol", "unknown")).lower()
            start, end = permission.get("FromPort"), permission.get("ToPort")
            ports = "all ports" if proto == "-1" or start is None else (str(start) if start == end else f"{start}-{end}")
            public_sources = [cidr for cidr, _ in sources]
            codes = []
            if proto == "-1":
                codes.append(("CRITICAL", "PUBLIC_ALL_PROTOCOLS", "Public source can reach all protocols and ports"))
            if any(cidr in {"0.0.0.0/0", "::/0"} for cidr in public_sources):
                if proto != "-1":
                    codes.append(("HIGH", "PUBLIC_INGRESS", "Ingress is open to the entire IPv4 or IPv6 internet"))
            try:
                lo, hi = (0, 65535) if start is None else (int(start), int(end if end is not None else start))
                exposed = sorted(p for p in SENSITIVE_PORTS if lo <= p <= hi)
            except (TypeError, ValueError):
                exposed = []
            if exposed:
                codes.append(("CRITICAL" if any(p in {22, 3389, 5985, 5986} for p in exposed) else "HIGH",
                              "PUBLIC_SENSITIVE_PORTS", "Public ingress includes sensitive service ports: " + ", ".join(map(str, exposed))))
            for severity, code, message in codes:
                findings.append({"severity": severity, "code": code, "group_id": gid,
                                 "permission": index, "protocol": proto, "ports": ports,
                                 "sources": public_sources, "message": message})
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (rank[f["severity"]], f["group_id"], f["permission"]))
    return {"groups_audited": len(groups), "finding_count": len(findings), "findings": findings}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="AWS DescribeSecurityGroups JSON export")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        result = audit(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Audited {result['groups_audited']} security group(s); {result['finding_count']} finding(s)")
        for f in result["findings"]:
            print(f"[{f['severity']}] {f['group_id']} rule {f['permission']} {f['protocol']} {f['ports']} {', '.join(f['sources'])}: {f['code']} — {f['message']}")
    return 1 if any(f["severity"] in {"CRITICAL", "HIGH"} for f in result["findings"]) else 0

if __name__ == "__main__":
    raise SystemExit(main())
