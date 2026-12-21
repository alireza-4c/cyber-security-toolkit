#!/usr/bin/env python3
"""Offline heuristic security review for Kubernetes JSON workload manifests."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

def _pod_spec(obj):
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}:
        return (spec.get("template") or {}).get("spec") or {}
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return None

def audit(document):
    objects = document.get("items", []) if isinstance(document, dict) and document.get("kind") == "List" else (document if isinstance(document, list) else [document])
    if not isinstance(objects, list):
        raise ValueError("Expected a Kubernetes JSON object, array, or kind: List")
    findings = []
    workloads = 0
    for obj_index, obj in enumerate(objects, 1):
        if not isinstance(obj, dict):
            continue
        pod = _pod_spec(obj)
        if pod is None:
            continue
        workloads += 1
        meta = obj.get("metadata") or {}
        workload = f"{obj.get('kind', 'Unknown')}/{meta.get('name', 'unnamed')}"
        def add(sev, code, target, msg):
            findings.append({"severity": sev, "code": code, "workload": workload, "target": target, "message": msg})
        if pod.get("hostNetwork") is True: add("HIGH", "HOST_NETWORK", "pod", "Pod shares the host network namespace")
        if pod.get("hostPID") is True: add("HIGH", "HOST_PID", "pod", "Pod shares the host PID namespace")
        if pod.get("hostIPC") is True: add("HIGH", "HOST_IPC", "pod", "Pod shares the host IPC namespace")
        for vol in pod.get("volumes", []) or []:
            if "hostPath" in vol:
                add("HIGH", "HOST_PATH_VOLUME", vol.get("name", "unnamed-volume"), "Pod mounts a host filesystem path")
        for container_type in ("containers", "initContainers", "ephemeralContainers"):
            for container in pod.get(container_type, []) or []:
                name = container.get("name", "unnamed")
                target = f"{container_type}/{name}"
                sec = container.get("securityContext") or {}
                if sec.get("privileged") is True: add("CRITICAL", "PRIVILEGED_CONTAINER", target, "Container runs in privileged mode")
                if sec.get("allowPrivilegeEscalation") is True: add("HIGH", "PRIVILEGE_ESCALATION", target, "Privilege escalation is explicitly allowed")
                if sec.get("runAsNonRoot") is not True: add("MEDIUM", "RUN_AS_NON_ROOT_NOT_ENFORCED", target, "runAsNonRoot is not explicitly true")
                if sec.get("readOnlyRootFilesystem") is not True: add("MEDIUM", "ROOT_FILESYSTEM_NOT_READ_ONLY", target, "readOnlyRootFilesystem is not explicitly true")
                caps = ((sec.get("capabilities") or {}).get("add") or [])
                if any(str(cap).upper() == "ALL" for cap in caps): add("HIGH", "ALL_CAPABILITIES_ADDED", target, "Container adds all Linux capabilities")
                image = str(container.get("image", ""))
                if image.endswith(":latest") or (":" not in image.rsplit("/", 1)[-1] and "@" not in image):
                    add("LOW", "FLOATING_IMAGE_TAG", target, "Image does not use an explicit immutable digest or version tag")
                resources = container.get("resources") or {}
                if not resources.get("limits"): add("LOW", "RESOURCE_LIMITS_MISSING", target, "Container has no resource limits")
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (rank[f["severity"]], f["workload"], f["target"], f["code"]))
    return {"workloads_audited": workloads, "finding_count": len(findings), "findings": findings}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Kubernetes JSON manifest or List")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        result = audit(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    if args.json: print(json.dumps(result, indent=2))
    else:
        print(f"Audited {result['workloads_audited']} workload(s); {result['finding_count']} finding(s)")
        for f in result["findings"]:
            print(f"[{f['severity']}] {f['workload']} {f['target']}: {f['code']} — {f['message']}")
    return 1 if any(f["severity"] in {"CRITICAL", "HIGH"} for f in result["findings"]) else 0

if __name__ == "__main__":
    raise SystemExit(main())
