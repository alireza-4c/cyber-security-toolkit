# Windows Security Toolkit

Focused, read-only utilities for Windows endpoint and platform security review.

## Projects

- [Windows Endpoint Baseline Auditor](endpoint-baseline-auditor/) — collects selected local security settings with PowerShell and evaluates a JSON snapshot offline with Python. Covers SMBv1, LLMNR, RDP NLA, UAC, Microsoft Defender real-time protection, and Windows Firewall profiles.

- [Windows Scheduled Task Auditor](scheduled-task-auditor/) — offline triage of normalized Task Scheduler exports for script-capable actions, remote references, encoded PowerShell arguments, and SYSTEM-privileged script tasks.

## Safety

Collectors are read-only. Run only on systems you own or are explicitly authorized to assess. Review snapshots before sharing because hostnames and configuration details may be sensitive.
