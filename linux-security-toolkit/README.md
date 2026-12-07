# Linux Security Toolkit

Practical, read-only utilities for Linux administration, baseline auditing, and hardening review.

## Published tools

| Tool | Purpose | Scope |
|---|---|---|
| [OpenSSH Server Configuration Auditor](ssh-config-auditor/) | Checks a single `sshd_config` file for common hardening gaps | Local, read-only static analysis |

## Operational principles

- Document supported distributions, required privileges, commands executed, expected output, and rollback steps.
- Prefer read-only inspection and safe defaults.
- Do not claim to reconstruct effective daemon configuration when Include files, Match blocks, or platform defaults are not evaluated.
- Validate SSH syntax with `sshd -t` and inspect effective settings with `sshd -T` on the target host.
