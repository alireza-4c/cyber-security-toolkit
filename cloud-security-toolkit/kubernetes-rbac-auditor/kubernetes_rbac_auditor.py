#!/usr/bin/env python3
"""Offline Kubernetes RBAC policy auditor for JSON exports."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from typing import Any

def audit_objects(document: Any) -> list[dict[str, str]]:
    if isinstance(document, dict) and document.get("kind") == "List":
        objects = document.get("items", [])
    elif isinstance(document, list):
        objects = document
    elif isinstance(document, dict):
        objects = [document]
    else:
        raise ValueError("Input must be a Kubernetes object, List, or array of objects")
    if not isinstance(objects, list):
        raise ValueError("Kubernetes List.items must be an array")

    findings: list[dict[str, str]] = []
    roles: dict[tuple[str, str], dict[str, Any]] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        kind = obj.get("kind", "")
        meta = obj.get("metadata") or {}
        name = str(meta.get("name", "<unnamed>"))
        namespace = str(meta.get("namespace", "default"))
        if kind in ("Role", "ClusterRole"):
            roles[(kind, name)] = obj
            for index, rule in enumerate(obj.get("rules") or []):
                if not isinstance(rule, dict):
                    continue
                verbs = rule.get("verbs") or []
                resources = rule.get("resources") or []
                groups = rule.get("apiGroups") or []
                if "*" in verbs:
                    findings.append({"severity":"HIGH","resource":f"{kind}/{name}","rule":f"rules[{index}]","message":"Wildcard verbs grant every action on matched resources."})
                if "*" in resources:
                    findings.append({"severity":"HIGH","resource":f"{kind}/{name}","rule":f"rules[{index}]","message":"Wildcard resources grant access across all resources in matched API groups."})
                if "*" in groups:
                    findings.append({"severity":"MEDIUM","resource":f"{kind}/{name}","rule":f"rules[{index}]","message":"Wildcard API groups broaden the policy to every API group."})
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            role_ref = obj.get("roleRef") or {}
            role_name = str(role_ref.get("name", ""))
            if role_name == "cluster-admin":
                findings.append({"severity":"CRITICAL","resource":f"{kind}/{name}","rule":"roleRef","message":"Binding grants the cluster-admin ClusterRole; verify every subject is explicitly authorized."})
            subjects = obj.get("subjects") or []
            for subject in subjects:
                if not isinstance(subject, dict):
                    continue
                if subject.get("kind") == "Group" and subject.get("name") in ("system:authenticated", "system:unauthenticated"):
                    findings.append({"severity":"HIGH","resource":f"{kind}/{name}","rule":"subjects","message":f"Broad system group {subject.get('name')} is bound to {role_ref.get('kind','Role')}/{role_name}."})
    return findings

def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Kubernetes RBAC JSON exports without connecting to a cluster.")
    parser.add_argument("input", type=Path, help="JSON file containing RBAC objects")
    args = parser.parse_args()
    try:
        findings = audit_objects(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
