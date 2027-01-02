# Linux Security Toolkit

Practical, read-only utilities for Linux administration, baseline auditing, and hardening review.

## Published tools

| Tool | Purpose | Scope |
|---|---|---|
| [OpenSSH Server Configuration Auditor](ssh-config-auditor/) | Checks a single `sshd_config` file for common hardening gaps | Local, read-only static analysis |
| [Systemd Service Unit Auditor](systemd-unit-auditor/) | Reviews one local `.service` file for privilege and sandboxing gaps | Offline, read-only static analysis |
| [SSH Authentication Log Triage](ssh-auth-log-triage/) | Flags repeated OpenSSH authentication failures and suspicious source-IP correlations | Offline, read-only log analysis |
| [Sudoers Policy Auditor](sudoers-policy-auditor/) | Flags NOPASSWD, disabled authentication, broad admin grants, and command wildcards | Offline, heuristic, read-only |
| [nftables Policy Auditor](nftables-policy-auditor/) | Reviews permissive base-chain policies, any-source accepts, sensitive TCP service ports, and wildcard interfaces | Offline, heuristic, read-only text analysis |
| [Linux sysctl Baseline Auditor](sysctl-baseline-auditor/) | Checks one sysctl.conf-style file against selected kernel and IPv4 hardening expectations | Offline, read-only single-file review |
| [auditd Ruleset Auditor](auditd-ruleset-auditor/) | Reviews selected audit rule coverage for identity files, execve, time changes, and immutable mode | Offline, read-only static analysis |
| [Linux File Capability Auditor](file-capability-auditor/) | Flags selected high-impact capabilities in exported getcap output | Offline, read-only text analysis |

## Operational principles

- Document supported distributions, required privileges, commands executed, expected output, and rollback steps.
- Prefer read-only inspection and safe defaults.
- Do not claim to reconstruct effective daemon configuration when Include files, Match blocks, drop-ins, or platform defaults are not evaluated.
- Validate SSH syntax with `sshd -t`; validate unit files with `systemd-analyze verify` and inspect effective settings on the target host.
- Validate sudoers syntax with `visudo -c`; treat heuristic findings as review prompts, not a complete policy verdict.
- File-capability findings are review prompts; confirm ownership, package provenance, file mode, and service context before remediation.

| [Mount Hardening Auditor](mount-hardening-auditor/) | Reviews exported `findmnt` JSON for missing nodev, nosuid, and noexec on selected temporary mounts; offline and read-only |
