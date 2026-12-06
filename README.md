# Cyber Security Toolkit

A curated collection of practical tools, scripts, labs, and learning notes for cybersecurity, network administration, and web security.

**Maintainer:** [@alireza-4c](https://github.com/alireza-4c)

## Scope

- **Linux Security Toolkit** — system hardening, auditing, and administration helpers.
- **Network Monitoring Toolkit** — diagnostics, monitoring, and troubleshooting utilities.
- **Web Security Toolkit** — web security checks and defensive testing helpers.
- **Cybersecurity Labs** — isolated, intentionally vulnerable practice environments and walkthroughs.
- **CVE Reports** — Persian technical analyses of important CVEs, affected versions, root-cause context, and remediation guidance.
- **Cybersecurity Notes** — structured notes and command references.
- **Python & Termux Tools** — small automation utilities and mobile-terminal helpers.
- **CiscoPanel Clean** — a future, independently reviewed and sanitized release; not included yet.

## Published projects and reports

| Project / Report | Description | Status |
|---|---|---|
| [Subnet Calculator](network-monitoring-toolkit/subnet-calculator/) | Offline IPv4/IPv6 CIDR calculator with JSON output and unit tests; standard library only. | Published |
| [TLS Certificate Inspector](network-monitoring-toolkit/tls-certificate-inspector/) | Single-host verified TLS certificate summary: SANs, issuer, expiry, TLS version, and cipher; standard library only. | Published |
| [DNS Security & Configuration Analyzer](network-monitoring-toolkit/dns-security-analyzer/) | Bounded DNS record queries with basic SPF/DMARC presence checks, JSON output, and offline packet-parser tests. | Published |
| [TCP Port Scanner](network-monitoring-toolkit/port-scanner/) | Python TCP connect scanner for one authorized host, with port ranges, bounded concurrency, documentation, and parser tests. | Published |
| [HTTP Security Header Audit](web-security-toolkit/http-header-audit/) | Passive, single-URL HEAD check for common browser security headers and cookie attributes; standard library only, no redirect following. | Published |
| [CVE-2026-140409 — ZITADEL Login V2](cve-reports/CVE-2026-140409/) | Persian analysis of an unauthenticated internal-function exposure, affected versions, impact, safe checks, and patch guidance. | Published |
| [CVE-2026-142505 — CyberPanel](cve-reports/CVE-2026-142505/) | گزارش فارسی نقص کنترل دسترسی در زمان‌بندی پشتیبان‌گیری WordPress، اثر بین tenantها و راهنمای اصلاح امن. | Published |

New practical network/security projects and verified CVE reports will be added regularly. Each report should distinguish confirmed facts from unknown implementation details and link to primary sources.

## Safety and authorization

Only use tools against systems you own or have explicit permission to assess. Do not use this repository to access, disrupt, or exfiltrate data from systems without authorization. Review each tool's documentation and test in an isolated lab before use.

## Getting started

Browse the folders above. Each project folder includes its own README with prerequisites, installation, usage examples, limitations, and safety notes. CVE reports include affected versions, impact, safe verification guidance, and vendor remediation references.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues should be reported privately as described in [SECURITY.md](SECURITY.md).

## License

Unless a subfolder states otherwise, this repository is distributed under the MIT License. See [LICENSE](LICENSE).
