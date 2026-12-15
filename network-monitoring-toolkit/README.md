# Network Monitoring & Diagnostics Toolkit

A collection of focused utilities for network administrators, students, and authorized security testers.

> Each tool documents its target scope, network behavior, limitations, and safe-use requirements. Read the project-specific README before execution.

## Published tools

| Tool | Purpose | Network behavior |
|---|---|---|
| [TCP Port Scanner](port-scanner/) | TCP reachability checks for selected ports | One explicitly supplied host; bounded port count and concurrency |
| [Subnet Calculator](subnet-calculator/) | IPv4/IPv6 CIDR calculations | Offline; sends no packets |
| [TLS Certificate Inspector](tls-certificate-inspector/) | Certificate identity, SAN, expiry, TLS version, and cipher summary | One TLS connection to one selected host and port; certificate verification remains enabled |
| [DNS Security & Configuration Analyzer](dns-security-analyzer/) | DNS record summary and basic SPF/DMARC presence checks | Bounded DNS queries for one explicitly supplied domain |
| [Cisco ACL Policy Auditor](acl-policy-auditor/) | Heuristic review of a local Cisco IOS-style IPv4 ACL export | Offline; reads a local text file and sends no packets |
| [Windows Firewall Policy Auditor](windows-firewall-policy-auditor/) | Reviews a normalized Windows Defender Firewall export for broad inbound access and RDP/SMB exposure | Offline; reads a local CSV and sends no packets |

## Recommended workflow

1. Select the tool matching the task.
2. Review its requirements, parameters, and limitations.
3. Confirm that the target is within your authorization.
4. Start with a lab or test endpoint.
5. Run the documented unit tests and compare output with the expected behavior.

## Design principles

- Small, single-purpose command-line utilities
- Python standard library wherever practical
- Bounded targets, timeouts, and concurrency
- Human-readable output; JSON where useful for automation
- Offline tests for parsers and core logic where practical

## Safety

Use these utilities only on systems and networks you own or are explicitly authorized to assess. They are not substitutes for a full network monitoring platform or a comprehensive vulnerability assessment.
