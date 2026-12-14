# Systemd Service Unit Auditor

A small, offline, read-only Python utility that reviews **one local systemd `.service` file** for selected privilege and sandboxing concerns.

## Requirements
- Python 3.9+
- No third-party packages
- Read access to the unit file

## Usage
```bash
python3 systemd_unit_auditor.py sample.service
python3 systemd_unit_auditor.py sample.service --json
python3 -m unittest -v
```
The sample is intentionally weak and synthetic. A non-zero exit status indicates at least one HIGH or ERROR finding.

## Checks
- Missing `User=` (system services normally default to root) and explicit `User=root`
- Disabled or weak `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem`, and `ProtectHome`
- Selected powerful capabilities in `CapabilityBoundingSet`
- Configured `AmbientCapabilities`
- Shell invocation through `ExecStart`

## Scope and limitations
- Reads one file; it does not inspect a live host, invoke `systemctl`, reload units, or change configuration.
- It does not resolve drop-ins, templates, environment expansion, specifiers, dependencies, or the effective merged unit.
- It uses simple key/value parsing, not a complete systemd parser. Repeated keys and complex quoting may differ from systemd interpretation.
- Findings are heuristics, not proof of exploitability or compliance. Some services legitimately require root or capabilities.
- Validate with `systemd-analyze verify /path/to/unit.service` and inspect effective settings with `systemctl cat` / `systemctl show` on the target host.

## Responsible use
Use only on unit files you own or are authorized to review. Treat findings as review prompts; assess service requirements and test hardening changes in a controlled environment. Do not apply automated changes based on this report.

## Tests
Tests use synthetic unit text and Python's standard `unittest`; they run offline.
