# Cloud Security Toolkit

Practical, offline-first utilities for reviewing cloud security configuration.

| Project | Purpose |
|---|---|
| [AWS IAM Policy Auditor](iam-policy-auditor/) | Flags broad Allow actions/resources, wildcard principals, and constructs requiring manual IAM scope review in local JSON policies. |\n| [AWS Security Group Auditor](security-group-auditor/) | Reviews exported IPv4/IPv6 ingress CIDRs, unrestricted protocols, and common sensitive ports. |\n| [S3 Public Access Auditor](s3-public-access-auditor/) | Reviews exported S3 bucket policies for public principals and all four Public Access Block settings; offline and read-only. |\n| [Kubernetes Manifest Security Auditor](kubernetes-manifest-auditor/) | Reviews Kubernetes JSON workloads for privileged containers, host access, capabilities, and baseline hardening gaps. |

All tools are advisory. Review each project's limitations and responsible-use notes before applying changes to production.
