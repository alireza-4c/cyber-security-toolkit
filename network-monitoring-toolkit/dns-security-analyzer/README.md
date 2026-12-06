# DNS Security & Configuration Analyzer

A small defensive DNS utility that queries one explicitly supplied domain and summarizes common DNS records plus the presence of SPF and DMARC policies.

## Features

- Queries A, AAAA, NS, MX, and TXT records.
- Checks the `_dmarc` TXT record and looks for SPF at the domain apex.
- Reports DNS response codes, record TTLs, and resolver errors.
- Supports JSON output, a custom resolver IP, UDP port, and per-query timeout.
- Uses only the Python standard library; no third-party packages.

## Requirements and installation

- Python 3.10 or newer.
- A reachable DNS resolver.
- No package installation is required.

Clone the repository, then enter this directory:

```bash
git clone https://github.com/alireza-4c/cyber-security-toolkit.git
cd cyber-security-toolkit/network-monitoring-toolkit/dns-security-analyzer
python dns_security_analyzer.py example.com
```

On systems where the resolver cannot be read from `/etc/resolv.conf` (commonly Windows), pass the IP address of your approved DNS resolver explicitly.

## Usage

```bash
python dns_security_analyzer.py example.com
python dns_security_analyzer.py example.com --server 1.1.1.1
python dns_security_analyzer.py example.com --server 192.0.2.53 --port 53 --timeout 2
python dns_security_analyzer.py example.com --json
python -m unittest -v
```

Use a resolver address appropriate for your environment. The documentation-only address `192.0.2.53` above is an example and is not expected to resolve queries.

### Parameters

| Parameter | Meaning | Default |
|---|---|---|
| `domain` | One domain name to inspect | Required |
| `--server` | Resolver IPv4 or IPv6 address | System resolver when available |
| `--port` | Resolver UDP port | `53` |
| `--timeout` | Timeout for each DNS query, from 0.1 to 15 seconds | `3.0` |
| `--json` | Emit a JSON report | Disabled |

## Interpreting the report

- **SPF**: checks for a TXT value beginning with `v=spf1` at the domain apex. Multiple SPF records are flagged because publishing multiple SPF policies can cause evaluation errors.
- **DMARC**: checks for a TXT value beginning with `v=DMARC1` at `_dmarc.<domain>`.
- **DNS records**: shows returned answer records and their TTLs. An empty answer is not automatically a security vulnerability; the record may legitimately be absent.
- This is a lightweight presence check, not a full SPF syntax evaluator, DMARC policy auditor, DNSSEC validator, or deliverability assessment.

## Safety and authorized use

Only query domains you own or are explicitly authorized to assess. The tool sends a bounded set of six DNS UDP queries to the selected resolver for one domain; it does not enumerate subdomains, perform zone transfers, scan address ranges, exploit services, or modify DNS data. Respect organizational policy and resolver rate limits.

## Limitations

- Uses UDP DNS. Truncated responses are reported rather than retried over TCP.
- Resolver discovery from `/etc/resolv.conf` is best-effort; specify `--server` when needed.
- DNS answers can vary by resolver, geography, caching, and time.
- It does not prove that an SPF or DMARC policy is correct or sufficient.

## Tests

The unit tests construct synthetic DNS packets locally and do not send network traffic:

```bash
python -m unittest -v
```

## License

This project follows the repository's MIT license.
