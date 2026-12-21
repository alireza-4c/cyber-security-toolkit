# Cloud Security Toolkit

Practical, offline-first utilities for reviewing cloud security configuration.

| Project | Purpose |
|---|---|
| [AWS IAM Policy Auditor](iam-policy-auditor/) | Flags broad Allow actions/resources, wildcard principals, and constructs requiring manual IAM scope review in local JSON policies. |\n| [AWS Security Group Auditor](security-group-auditor/) | Reviews exported IPv4/IPv6 ingress CIDRs, unrestricted protocols, and common sensitive ports. |\n| [Kubernetes Manifest Security Auditor](kubernetes-manifest-auditor/) | Reviews Kubernetes JSON workloads for privileged containers, host access, capabilities, and baseline hardening gaps. |

All tools are advisory. Review each project's limitations and responsible-use notes before applying changes to production.
