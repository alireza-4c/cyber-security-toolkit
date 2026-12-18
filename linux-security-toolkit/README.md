# Linux Security Toolkit

Practical, read-only utilities for Linux administration, baseline auditing, and hardening review.

## Published tools

| Tool | Purpose | Scope |
|---|---|---|
| [OpenSSH Server Configuration Auditor](ssh-config-auditor/) | Checks a single `sshd_config` file for common hardening gaps | Local, read-only static analysis |
| [Systemd Service Unit Auditor](systemd-unit-auditor/) | Reviews one local `.service` file for privilege and sandboxing gaps | Offline, read-only static analysis |
| [SSH Authentication Log Triage](ssh-auth-log-triage/) | Flags repeated OpenSSH authentication failures and suspicious source-IP correlations | Offline, read-only log analysis |

## Operational principles

- Document supported distributions, required privileges, commands executed, expected output, and rollback steps.
- Prefer read-only inspection and safe defaults.
- Do not claim to reconstruct effective daemon configuration when Include files, Match blocks, drop-ins, or platform defaults are not evaluated.
- Validate SSH syntax with `sshd -t`; validate unit files with `systemd-analyze verify` and inspect effective settings on the target host.
