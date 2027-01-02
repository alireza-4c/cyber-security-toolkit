<!--
  Cyber Security Toolkit
  Maintainer: Alireza Sanaei (@alireza-4c)
-->

<div align="center">

# Cyber Security Toolkit

### Practical Cybersecurity · Network Security · Web Application Security · Security Engineering

<p>
  <a href="https://github.com/alireza-4c"><img src="https://img.shields.io/badge/GitHub-alireza--4c-181717?style=for-the-badge&logo=github" alt="GitHub profile"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Focus-Security%20Engineering-0A7EA4?style=for-the-badge" alt="Security engineering">
</p>

**An open-source portfolio of practical security tools, defensive audits, hands-on labs, and vulnerability research.**

[Explore featured projects](#-featured-projects) · [Browse the catalog](#-project-catalog) · [Responsible use](#-responsible-use)

</div>

---

## About this repository

**Cyber Security Toolkit** is maintained by [Alireza Sanaei](https://github.com/alireza-4c). It collects documented, reproducible projects across network security, Linux hardening, web application security, cloud security, Python automation, and vulnerability research.

The goal is practical security engineering: small tools that solve a clearly defined problem, explain their scope, and can be reviewed and tested. Projects favor safe defaults, transparent behavior, offline tests where practical, and documentation that distinguishes findings from assumptions.

## Featured projects

| Project | Area | Practical value |
|---|---|---|
| [TCP Port Scanner](network-monitoring-toolkit/port-scanner/) | Network security | Checks TCP connectivity for a bounded port selection on one explicitly supplied host. |
| [Subnet Calculator](network-monitoring-toolkit/subnet-calculator/) | Network engineering | Calculates IPv4 and IPv6 subnet details offline. |
| [TLS Certificate Inspector](network-monitoring-toolkit/tls-certificate-inspector/) | Network / TLS | Inspects a TLS endpoint while retaining certificate and hostname verification. |
| [Offline TLS Posture Auditor](network-monitoring-toolkit/tls-posture-auditor/) | Network / TLS | Audits exported TLS inventory reports offline for protocol, certificate-lifetime, cipher, signature, and verification signals. |
| [DNS Security & Configuration Analyzer](network-monitoring-toolkit/dns-security-analyzer/) | DNS security | Reviews selected DNS records and basic SPF/DMARC presence. |
| [Cisco ACL Policy Auditor](network-monitoring-toolkit/acl-policy-auditor/) | Network defense | Reviews a local Cisco IOS-style IPv4 ACL export for broad permits and risky management services. |
| [Windows Firewall Policy Auditor](network-monitoring-toolkit/windows-firewall-policy-auditor/) | Network defense | Audits a normalized Windows Defender Firewall export for broad inbound access and exposed RDP/SMB; offline and read-only. |
| [Windows Endpoint Baseline Auditor](windows-security-toolkit/endpoint-baseline-auditor/) | Windows security | Collects selected endpoint settings read-only and evaluates SMBv1, LLMNR, RDP NLA, UAC, Defender, and firewall profiles offline. |
| [Windows Scheduled Task Auditor](windows-security-toolkit/scheduled-task-auditor/) | Windows security | Triage of normalized scheduled-task exports for script-capable actions, remote references, encoded PowerShell, and SYSTEM-privileged script tasks; offline and read-only. |
| [DHCP Snooping Auditor](network-monitoring-toolkit/dhcp-snooping-auditor/) | Network defense | Reviews normalized switch-port data for DHCP snooping trust-boundary and edge-port hardening gaps; offline and read-only. |
| [Zeek Connection Log Triage](network-monitoring-toolkit/zeek-conn-log-triage/) | Network monitoring | Reviews normalized Zeek connection CSV for unusual destination/port fan-out and regular outbound intervals; offline and read-only. |
| [File Integrity Auditor](network-monitoring-toolkit/file-integrity-auditor/) | Host integrity | Creates and verifies SHA-256 directory baselines; reports added, missing, and modified files; offline and read-only during verification. |
| [SSH Authentication Log Triage](linux-security-toolkit/ssh-auth-log-triage/) | Linux / SSH security | Reviews local OpenSSH authentication logs for repeated failures, invalid-user probing, and failure-plus-success source correlations; offline and read-only. |
| [Sudoers Policy Auditor](linux-security-toolkit/sudoers-policy-auditor/) | Linux security | Flags risky sudoers patterns such as NOPASSWD, disabled authentication, broad admin grants, and command wildcards; heuristic and read-only. |
| [nftables Policy Auditor](linux-security-toolkit/nftables-policy-auditor/) | Linux / network defense | Reviews exported nftables text for permissive base-chain policies, any-source accepts, and sensitive accepted TCP ports; offline and read-only. |
| [Linux sysctl Baseline Auditor](linux-security-toolkit/sysctl-baseline-auditor/) | Linux hardening | Checks one sysctl.conf-style file for selected kernel and IPv4 hardening gaps; offline, read-only, and heuristic. |
| [Linux auditd Ruleset Auditor](linux-security-toolkit/auditd-ruleset-auditor/) | Linux auditing | Reviews exported auditd rules for selected identity-file watches, execve, time-change coverage, and immutable mode; offline and read-only. |
| [Linux File Capability Auditor](linux-security-toolkit/file-capability-auditor/) | Linux security | Reviews exported `getcap -r` output for selected high-impact file capabilities; offline and read-only. |
| [Linux Mount Hardening Auditor](linux-security-toolkit/mount-hardening-auditor/) | Linux hardening | Reviews exported `findmnt` JSON for missing `nodev`, `nosuid`, and `noexec` on selected temporary mounts; offline and read-only. |
| [AWS IAM Policy Auditor](cloud-security-toolkit/iam-policy-auditor/) | Cloud security | Audits local IAM policy JSON for broad Allow permissions and wildcard principals; works offline. |
| [AWS Security Group Auditor](cloud-security-toolkit/security-group-auditor/) | Cloud security | Reviews exported security-group ingress for internet-wide sources, unrestricted protocols, and sensitive public ports; offline. |
| [Kubernetes Manifest Security Auditor](cloud-security-toolkit/kubernetes-manifest-auditor/) | Cloud-native security | Reviews Kubernetes JSON workloads for privileged containers, host namespace access, HostPath, and container hardening gaps; offline. |
| [Kubernetes RBAC Auditor](cloud-security-toolkit/kubernetes-rbac-auditor/) | Cloud-native security | Reviews Kubernetes RBAC JSON for wildcard permissions, cluster-admin bindings, and broad system groups; offline. |
| [S3 Public Access Auditor](cloud-security-toolkit/s3-public-access-auditor/) | Cloud security | Reviews exported S3 bucket policies for public principals and checks all four Public Access Block settings; offline and read-only. |
| [OpenSSH Configuration Auditor](linux-security-toolkit/ssh-config-auditor/) | Linux security | Performs read-only baseline checks on an sshd configuration file. |
| [HTTP Security Header Audit](web-security-toolkit/http-header-audit/) | Web security | Passively checks one URL for common HTTP security headers and cookie attributes. |
| [Offline Web Access Log Analyzer](log-analysis-toolkit/access-log-analyzer/) | Log analysis | Reviews local Apache/Nginx combined logs for selected reconnaissance and error patterns. |
| [Windows Authentication Event Triage](log-analysis-toolkit/windows-auth-log-triage/) | Windows / log analysis | Offline triage of exported 4624/4625/4740 Security events for failure bursts, same-source success candidates, and account lockouts. |

## Project catalog

### Network security and monitoring

Tools for network diagnostics, protocol configuration review, subnet planning, and defensive policy analysis.

- [Network Monitoring Toolkit](network-monitoring-toolkit/)
- [TCP Port Scanner](network-monitoring-toolkit/port-scanner/)
- [Subnet Calculator](network-monitoring-toolkit/subnet-calculator/)
- [TLS Certificate Inspector](network-monitoring-toolkit/tls-certificate-inspector/)
- [Offline TLS Posture Auditor](network-monitoring-toolkit/tls-posture-auditor/) — offline review of normalized TLS inventory JSON for legacy protocol versions, certificate expiry, weak cipher/signature markers, and recorded verification failures.
- [DNS Security & Configuration Analyzer](network-monitoring-toolkit/dns-security-analyzer/)
- [Cisco ACL Policy Auditor](network-monitoring-toolkit/acl-policy-auditor/)
- [Windows Firewall Policy Auditor](network-monitoring-toolkit/windows-firewall-policy-auditor/) — offline review of broad inbound rules, RDP/SMB exposure, and rule scope.
- [DHCP Snooping Auditor](network-monitoring-toolkit/dhcp-snooping-auditor/) — offline review of DHCP snooping trust boundaries, uplinks, and access-port STP protections.
- [Zeek Connection Log Triage](network-monitoring-toolkit/zeek-conn-log-triage/) — offline heuristics for connection fan-out, port diversity, and regular outbound session intervals.
- [File Integrity Auditor](network-monitoring-toolkit/file-integrity-auditor/) — offline SHA-256 directory baselines and change detection for added, missing, or modified files.

### Windows endpoint security
- [Windows Security Toolkit](windows-security-toolkit/)
- [Windows Endpoint Baseline Auditor](windows-security-toolkit/endpoint-baseline-auditor/) — read-only PowerShell snapshot plus offline Python evaluation of selected Windows security controls.
- [Windows Scheduled Task Auditor](windows-security-toolkit/scheduled-task-auditor/) — offline triage of normalized Task Scheduler exports for suspicious execution patterns.

### Cloud security
- [Cloud Security Toolkit](cloud-security-toolkit/)
- [AWS IAM Policy Auditor](cloud-security-toolkit/iam-policy-auditor/)
- [AWS Security Group Auditor](cloud-security-toolkit/security-group-auditor/)
- [Kubernetes Manifest Security Auditor](cloud-security-toolkit/kubernetes-manifest-auditor/)
- [S3 Public Access Auditor](cloud-security-toolkit/s3-public-access-auditor/) — offline review of exported S3 bucket policies for public principals and Public Access Block settings.
- [Kubernetes RBAC Auditor](cloud-security-toolkit/kubernetes-rbac-auditor/)
- [Kubernetes NetworkPolicy Auditor](cloud-security-toolkit/kubernetes-networkpolicy-auditor/) — offline review of Kubernetes NetworkPolicy JSON for broad peers, all-address CIDRs, unrestricted ports, and default-deny policy signals.

### Linux security and hardening
- [Linux Security Toolkit](linux-security-toolkit/)
- [OpenSSH Server Configuration Auditor](linux-security-toolkit/ssh-config-auditor/)
- [Systemd Service Unit Auditor](linux-security-toolkit/systemd-unit-auditor/)
- [SSH Authentication Log Triage](linux-security-toolkit/ssh-auth-log-triage/)
- [Sudoers Policy Auditor](linux-security-toolkit/sudoers-policy-auditor/)
- [nftables Policy Auditor](linux-security-toolkit/nftables-policy-auditor/) — offline heuristic review of exported nftables rulesets for broad accepts and exposed service ports.
- [Linux sysctl Baseline Auditor](linux-security-toolkit/sysctl-baseline-auditor/) — offline review of one sysctl.conf-style file for selected kernel/network hardening settings.
- [Linux auditd Ruleset Auditor](linux-security-toolkit/auditd-ruleset-auditor/) — offline review of exported auditd rules for selected file watches, execve, time-change syscalls, and immutable mode.
- [Linux File Capability Auditor](linux-security-toolkit/file-capability-auditor/) — offline triage of exported `getcap -r` output for selected high-impact file capabilities.
- [Linux Mount Hardening Auditor](linux-security-toolkit/mount-hardening-auditor/) — offline review of `findmnt` JSON for missing `nodev`, `nosuid`, and `noexec` on selected temporary mounts.

### Web application security
- [Web Security Toolkit](web-security-toolkit/)
- [HTTP Security Header Audit](web-security-toolkit/http-header-audit/)

### Supply-chain and CI/CD security

- [Supply Chain Security Toolkit](supply-chain-security-toolkit/)
- [GitHub Actions Hardening Auditor](supply-chain-security-toolkit/github-actions-hardening-auditor/) — offline, read-only heuristic checks for risky workflow triggers, token permissions, unpinned actions, and credential persistence.

### Vulnerability research and CVE analysis
- [CVE Reports](cve-reports/)

### Labs, notes, and automation
- [Cybersecurity Labs](cybersecurity-labs/)
- [Cybersecurity Notes](cybersecurity-notes/)
- [Python & Termux Tools](python-and-termux-tools/)
- [CiscoPanel Clean](ciscopanel-clean/)

## Technology and focus areas

- **Network security:** TCP/IP, DNS, TLS, subnetting, network diagnostics, access-control lists, Windows Firewall policy review, DHCP snooping, switch-port hardening, monitoring.
- **Web security:** HTTP, security headers, web application testing, vulnerability analysis.
- **System security:** Linux administration, SSH configuration review, sudoers policy review, Windows endpoint baseline checks, scheduled-task review, authentication-log triage, auditd ruleset review, hardening.
- **Cloud security:** AWS IAM policy review, security-group ingress exposure, and Kubernetes workload/RBAC hardening.
- **Log analysis:** offline web access-log parsing, Windows authentication-event triage, HTTP status summaries, and heuristic triage.
- **Automation:** Python, command-line utilities, JSON, unit testing.
- **Research:** CVE analysis, technical documentation, remediation guidance.

## Quick start
1. Choose a project from the catalog.
2. Read its project-specific README before execution.
3. Review prerequisites, target scope, network behavior, and limitations.
4. Use the documented command with an authorized target or sample data.
5. Run included offline tests when available.

Most utilities use the Python standard library. Python version requirements and exact commands are documented in each project directory.

## Quality and safety principles
- **Explicit scope:** every tool states whether it is offline, local-file based, or contacts a specific host or URL.
- **Safe defaults:** no destructive actions, stealth behavior, credential collection, or uncontrolled target discovery.
- **Least privilege:** tools request only the access needed for their stated function.
- **Reproducibility:** provide sample data and offline tests where practical.
- **Honest reporting:** document limitations and avoid presenting heuristic results as proof of exploitability.
- **Privacy:** never commit credentials, private keys, customer data, private infrastructure details, or sensitive operational records.

## Responsible use

This repository is intended for education, defensive engineering, and authorized security assessments.

- Use tools only on systems and networks you own or have explicit permission to assess.
- Do not use this repository to disrupt, exploit, access, or extract data from third-party systems.
- Respect applicable laws, rules of engagement, and service policies.
- Prefer isolated labs and synthetic data for practice.
- Review each project's safety notes and limitations before use.

## Contributing
- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md).
- Submit only code and material you have the right to publish.

## License

Unless a project directory states otherwise, this repository is distributed under the [MIT License](LICENSE).

---

<div align="center">

Maintained by **[Alireza Sanaei](https://github.com/alireza-4c)**

[GitHub](https://github.com/alireza-4c) · [Cyber Security Toolkit](https://github.com/alireza-4c/cyber-security-toolkit) · [LinkedIn](https://www.linkedin.com/in/alireza-sanaei-890202243/)

<sub>Network Security · Penetration Testing · Web Security · Security Research</sub>

</div>
