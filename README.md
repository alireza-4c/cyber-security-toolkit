<!--
  Cyber Security Toolkit
  Maintainer: alireza-4c
-->

<div align="center">

# Cyber Security Toolkit

### Practical security engineering · Network tooling · Web security · Technical research

<p>
  <a href="https://github.com/alireza-4c"><img src="https://img.shields.io/badge/GitHub-alireza--4c-181717?style=for-the-badge&logo=github" alt="GitHub"></a>
  <img src="https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge" alt="MIT License">
  <img src="https://img.shields.io/badge/Language-Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Focus-Defensive%20Security-0A7EA4?style=for-the-badge" alt="Defensive Security">
</p>

**An organized collection of practical tools, security labs, and evidence-based vulnerability research.**

[Explore tools](#-project-catalog) · [Read CVE reports](#-vulnerability-research) · [Safety](#-responsible-use)

</div>

---

## Overview

This repository is maintained by [Alireza Sanaei](https://github.com/alireza-4c) and brings together small, documented utilities and technical research across:

- Network diagnostics, monitoring, and troubleshooting
- Linux and system security
- Web application security and defensive testing
- Vulnerability analysis and remediation guidance
- Practical labs, automation, and technical notes

The emphasis is on **clear scope, safe defaults, reproducible behavior, and useful documentation**. Each published tool should explain what it does, how to run it, what it does not do, and how to test it safely.

## Project catalog

### Network monitoring & diagnostics

| Project | What it does | Implementation |
|---|---|---|
| [TCP Port Scanner](network-monitoring-toolkit/port-scanner/) | Checks TCP connectivity for a bounded port selection on one explicitly supplied host | Python · standard library |
| [Subnet Calculator](network-monitoring-toolkit/subnet-calculator/) | Calculates IPv4/IPv6 CIDR details offline, with human-readable and JSON output | Python · standard library |
| [TLS Certificate Inspector](network-monitoring-toolkit/tls-certificate-inspector/) | Inspects one TLS endpoint with normal certificate and hostname verification | Python · standard library |
| [DNS Security & Configuration Analyzer](network-monitoring-toolkit/dns-security-analyzer/) | Queries selected DNS records and checks basic SPF/DMARC presence | Python · standard library |
| [Cisco ACL Policy Auditor](network-monitoring-toolkit/acl-policy-auditor/) | Audits a local IOS-style IPv4 ACL export for broad permits and risky management services | Python · standard library |

Start here: [Network Monitoring Toolkit](network-monitoring-toolkit/)

### Cloud security

| Project | What it does |
|---|---|
| [AWS IAM Policy Auditor](cloud-security-toolkit/iam-policy-auditor/) | Audits a local IAM policy JSON file for broad Allow actions/resources and wildcard principals; fully offline and read-only |

Start here: [Cloud Security Toolkit](cloud-security-toolkit/)

### Linux security

| Project | What it does |
|---|---|
| [OpenSSH Server Configuration Auditor](linux-security-toolkit/ssh-config-auditor/) | Performs read-only baseline checks on one sshd_config file; does not expand Include or Match rules |

### Web application security

| Project | What it does |
|---|---|
| [HTTP Security Header Audit](web-security-toolkit/http-header-audit/) | Performs a passive, single-URL check of common HTTP security headers and cookie attributes |

Start here: [Web Security Toolkit](web-security-toolkit/)

### Vulnerability research

Technical CVE reports are written in Persian, retain original vulnerability identifiers and technical terminology, and distinguish confirmed evidence from assumptions.

| Advisory | Focus |
|---|---|
| [CVE-2026-140409 — ZITADEL Login V2](cve-reports/CVE-2026-140409/) | Authentication and internal-function exposure; affected versions, impact, and remediation |
| [CVE-2026-142505 — CyberPanel](cve-reports/CVE-2026-142505/) | Authorization boundaries in WordPress remote-backup scheduling and tenant isolation |

Browse all reports: [CVE Reports](cve-reports/)

### Additional areas

| Directory | Scope |
|---|---|
| [Linux Security Toolkit](linux-security-toolkit/) | Linux administration, hardening, and auditing utilities |
| [Cybersecurity Labs](cybersecurity-labs/) | Isolated practice environments and walkthroughs |
| [Cybersecurity Notes](cybersecurity-notes/) | Structured technical notes and command references |
| [Python & Termux Tools](python-and-termux-tools/) | Small Python automation and mobile-terminal utilities |
| [CiscoPanel Clean](ciscopanel-clean/) | Reserved for a separately reviewed and sanitized release; not represented as a production-ready public release |

## Repository layout

```text
cyber-security-toolkit/
├── cloud-security-toolkit/\n│   └── iam-policy-auditor/\n├── ciscopanel-clean/
├── cve-reports/
├── cybersecurity-labs/
├── cybersecurity-notes/
├── linux-security-toolkit/
├── network-monitoring-toolkit/
│   ├── acl-policy-auditor/
│   ├── dns-security-analyzer/
│   ├── port-scanner/
│   ├── subnet-calculator/
│   └── tls-certificate-inspector/
├── python-and-termux-tools/
└── web-security-toolkit/
```

## Getting started

1. Open a project directory from the catalog.
2. Read its README before running anything.
3. Check prerequisites, scope, network behavior, and limitations.
4. Use a supported Python version and follow the documented commands.
5. Run the included tests where available.

Most published utilities use only the Python standard library. Individual project documentation is authoritative for version requirements and test coverage.

## Quality principles

- **Explicit scope:** tools state whether they operate offline, against one host, one URL, or a bounded set of records.
- **Safe defaults:** avoid destructive actions, broad target discovery, and unnecessary privileges.
- **Verifiable claims:** research reports link to primary advisories and clearly label unknown implementation details.
- **Useful tests:** include offline unit tests where practical; never imply tests passed unless they were actually executed.
- **Maintainable documentation:** installation, usage, parameters, sample output, limitations, and safety notes belong with each tool.

## Responsible use

These projects are intended for education, defensive engineering, and authorized security assessments.

- Use tools only on systems and networks you own or have explicit permission to assess.
- Do not use this repository to access, disrupt, exploit, or exfiltrate data from third-party systems.
- Review each tool's documented scope and rate limits before use.
- Practice in isolated labs with synthetic data whenever possible.

## Contributing

Contributions that improve correctness, documentation, tests, and defensive value are welcome.

- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md).
- Do not submit secrets, private infrastructure details, customer data, or code you do not have permission to publish.

## License

Unless a subdirectory states otherwise, this repository is released under the [MIT License](LICENSE).

---

<div align="center">

Maintained by **[Alireza Sanaei](https://github.com/alireza-4c)**

<sub>Security research · Network security · Web security · Software engineering</sub>

</div>
