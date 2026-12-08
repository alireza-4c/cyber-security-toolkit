# OpenSSH Server Configuration Auditor

A read-only Python utility for checking selected hardening settings in the **global section** of an OpenSSH `sshd_config` file.

## What it checks

- `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`
- `PubkeyAuthentication`, `X11Forwarding`
- `MaxAuthTries`, `LoginGraceTime`
- `ClientAliveInterval`, `ClientAliveCountMax`

Missing directives are reported as `REVIEW`, not silently treated as secure defaults. The tool uses only the Python standard library and does not modify configuration, restart services, open sockets, or connect to a target.

## Requirements and usage

Python 3.9+.

```bash
# Audit the default /etc/ssh/sshd_config
python3 audit_sshd_config.py

# Audit a supplied configuration file
python3 audit_sshd_config.py ./sshd_config

# Run offline unit tests
python3 -m unittest -v
```

Exit codes: `0` = all checked values explicitly meet this baseline; `1` = one or more items need review; `2` = input file could not be read.

## Scope and limitations

This is a deliberately small file-level check, **not** a complete OpenSSH configuration interpreter:

- It stops at the first `Match` block and does not evaluate per-user/per-host rules.
- It does not expand `Include` directives.
- It does not reconstruct all version-specific defaults or effective daemon behavior.
- It checks the last occurrence of a directive in the global section.

For the effective configuration on the server, use the installed OpenSSH tools:

```bash
sudo sshd -t
sudo sshd -T
sudo sshd -T -C user=testuser,host=server.example,addr=192.0.2.10
```

Replace the example connection attributes with values relevant to your environment. Consult `sshd_config(5)` for the installed OpenSSH version.

## Safe remediation workflow

1. Keep an existing administrative SSH session open.
2. Back up the configuration before editing.
3. Confirm key-based access and recovery access before disabling password authentication.
4. Validate syntax with `sshd -t`.
5. Inspect effective settings with `sshd -T`, including relevant `-C` contexts.
6. Reload only after validation, then test a new session before closing the original one.

## Responsible use

Use only on systems you administer or are explicitly authorized to assess. A clean result from this script does not prove that the running SSH service is secure.

MIT (repository-level license).
