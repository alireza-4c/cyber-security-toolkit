# Network Monitoring & Diagnostics Toolkit

A collection of focused utilities for network administrators, students, and authorized security testers.

> Each tool documents its target scope, network behavior, limitations, and safe-use requirements. Read the project-specific README before execution.

## Published tools

| Tool | Purpose | Network behavior |
|---|---|---|
| [TCP Port Scanner](port-scanner/) | TCP reachability checks for selected ports | One explicitly supplied host; bounded port count and concurrency |
| [Subnet Calculator](subnet-calculator/) | IPv4/IPv6 CIDR calculations | Offline; sends no packets |
| [TLS Certificate Inspector](tls-certificate-inspector/) | Certificate identity, SAN, expiry, TLS version, and cipher summary | One TLS connection; certificate verification remains enabled |
| [Offline TLS Posture Auditor](tls-posture-auditor/) | Reviews normalized TLS inventory JSON for legacy protocols, expiry, weak cipher/signature markers, and recorded verification failures | Offline; local JSON only |
| [DNS Security & Configuration Analyzer](dns-security-analyzer/) | DNS record summary and SPF/DMARC checks | Bounded DNS queries for one domain |
| [Cisco ACL Policy Auditor](acl-policy-auditor/) | Heuristic review of local Cisco IOS-style ACL export | Offline |
| [Windows Firewall Policy Auditor](windows-firewall-policy-auditor/) | Reviews normalized Windows Firewall export for broad inbound access and RDP/SMB exposure | Offline |
| [DHCP Snooping Auditor](dhcp-snooping-auditor/) | Reviews switch-port data for DHCP snooping trust-boundary and edge-port hardening gaps | Offline |
| [Zeek Connection Log Triage](zeek-conn-log-triage/) | Flags unusual destination/port fan-out and regular outbound session intervals in normalized Zeek connection CSV | Offline; local file only |
| [File Integrity Auditor](file-integrity-auditor/) | Creates and verifies SHA-256 directory baselines; reports added, missing, and modified files | Offline; local files only |

## Recommended workflow
1. Select the tool matching the task.
2. Review its requirements, parameters, and limitations.
3. Confirm authorization for the data or target.
4. Start with a lab or sample data.
5. Run the documented unit tests and compare output with expected behavior.

## Design and safety
Small, single-purpose utilities; Python standard library where practical; bounded targets and transparent behavior; offline tests for parsers and core logic where practical. Use only systems and logs you are authorized to assess. These tools are not substitutes for a full monitoring platform or incident-response process.
