# OpenSSH Server Configuration Auditor

A small, read-only Python utility that checks one `sshd_config` file against a practical hardening baseline.

## Features

- Checks root login, empty-password authentication, password authentication, keyboard-interactive authentication, X11 forwarding, TCP forwarding, authentication-attempt limits, login grace time, and idle-session keepalives.
- Prints human-readable findings or JSON.
- Uses only the Python standard library.
- Does not connect to a server, change configuration, restart services, or execute shell commands.

## Requirements

- Python 3.9+
- Read access to the configuration file being inspected

## Usage

Inspect the default configuration path:

```bash
python3 ssh_config_auditor.py
```

Inspect a specific file:

```bash
python3 ssh_config_auditor.py --config ./sshd_config
```

Generate JSON:

```bash
python3 ssh_config_auditor.py --config ./sshd_config --json
```

Example output (illustrative):

```text
SSH configuration baseline: ./sshd_config
Global directives parsed: 8
[HIGH] PermitRootLogin: Direct root SSH login is enabled or not explicitly restricted.
  Recommendation: Set PermitRootLogin no, or use prohibit-password only when key-based root access is justified.
[MEDIUM] PasswordAuthentication: Password-based SSH authentication is enabled or not explicitly disabled.
  Recommendation: Prefer key-based authentication and set PasswordAuthentication no where operationally supported.
```

## Important limitations

This is a lightweight static baseline check, not a complete OpenSSH configuration interpreter:

- It reads only the file supplied with `--config`; `Include` files are reported but not expanded.
- `Match` blocks are reported but not evaluated.
- It does not reconstruct every OpenSSH default or distribution-specific behavior.
- A finding is a review signal, not proof that the running daemon has that effective setting.

For authoritative validation on the target host, review the effective configuration and syntax:

```bash
sudo sshd -t
sudo sshd -T
```

Review any proposed hardening change against access requirements and keep an existing administrative session available before restarting SSH.

## Exit codes

- `0`: no HIGH or CRITICAL findings
- `1`: at least one HIGH or CRITICAL finding
- `2`: input file could not be read

## Responsible use

Use this utility only on systems you administer or are explicitly authorized to assess. It is designed for local defensive auditing.
