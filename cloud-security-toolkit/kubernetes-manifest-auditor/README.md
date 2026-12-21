# Kubernetes Manifest Security Auditor

An offline, read-only Python utility that reviews Kubernetes workload manifests supplied as JSON. It flags risky Pod and container settings without connecting to a cluster or changing resources.

## Checks
- Privileged containers and explicit privilege escalation.
- Host network, PID, and IPC namespace sharing.
- HostPath volume mounts.
- Missing explicit `runAsNonRoot` and `readOnlyRootFilesystem` hardening.
- Adding all Linux capabilities.
- Floating image tags and missing container resource limits.

Supports JSON objects, arrays, Kubernetes `kind: List`, and Pod templates in Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and CronJob objects.

## Usage
Python 3.9+, standard library only. Export or render manifests to JSON before running:

```bash
python kubernetes_manifest_auditor.py sample_manifest.json
python kubernetes_manifest_auditor.py sample_manifest.json --json
python -m unittest -v
```

Exit codes: 0 no high/critical findings, 1 high/critical findings, 2 input/parse error.

## Limitations
JSON only: this tool does not parse YAML, Helm templates, Kustomize overlays, CRDs, or live cluster state. It does not evaluate admission policies, RBAC, network policies, seccomp/AppArmor profiles, image signatures, vulnerability databases, runtime behavior, or effective security after defaults and mutations. Findings are heuristic; missing fields can be supplied by cluster defaults or admission controllers. A clean result is not proof of Kubernetes compliance.

## Responsible use
Use only manifests you own or are authorized to review. Training sample data is synthetic. Review each finding with the cluster's version, admission configuration, and operational requirements before changing production workloads.
