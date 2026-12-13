# Offline Web Access Log Analyzer

A dependency-free Python utility for reviewing **local Apache/Nginx combined access logs**. It summarizes HTTP status codes and client activity, then flags a small set of transparent heuristics that can help an analyst triage noisy logs.

## Features

- Parses the documented combined-log format.
- Counts status codes, unique clients, requests, and unique paths.
- Flags common sensitive-file probes (for example `/.env` and `/.git/`).
- Flags user-agent strings containing common scanner names.
- Flags repeated HTTP 401/403 and 404 responses per client using a configurable threshold.
- Supports human-readable and JSON output.

## Requirements

- Python 3.10+
- Standard library only; no packages or network access required.

## Usage

From this directory:

```bash
python access_log_analyzer.py sample-access.log
python access_log_analyzer.py sample-access.log --threshold 3
python access_log_analyzer.py sample-access.log --json
python -m unittest -v
```

Analyze a copied log file from an authorized system:

```bash
python access_log_analyzer.py /path/to/access.log --threshold 10 --json
```

The program opens the specified file read-only. It does not send requests, resolve domains, block clients, modify logs, or change server configuration.

## Detection logic

| Finding | Trigger |
|---|---|
| `sensitive_path_probe` | Request path contains one of the explicit sensitive-path markers in the source |
| `scanner_user_agent` | User-Agent contains a known scanner identifier |
| `repeated_auth_errors` | At least threshold responses with status 401 or 403 from one IP |
| `repeated_not_found` | At least threshold responses with status 404 from one IP |

The threshold defaults to 5. The rules are intentionally simple and inspectable. Review the source before adapting the marker lists for your environment.

## Limitations

- This is a triage aid, not a SIEM, WAF, IDS, or forensic parser.
- Only the Apache/Nginx combined-log shape implemented by the regular expression is supported; other formats may be counted as malformed.
- Timestamps are preserved but not normalized or grouped into time windows. Request-rate spikes are not inferred.
- NAT, reverse proxies, shared IPs, spoofed User-Agent strings, and legitimate scanners can create false positives or obscure attribution.
- The utility does not parse forwarded headers or determine the trusted proxy chain.
- A heuristic match is not proof of compromise or malicious intent.

## Responsible use and privacy

Use only logs you are authorized to access. Access logs can contain IP addresses, URLs, query strings, and other personal or sensitive data. Minimize retention, redact data before sharing, and follow your organization's privacy and incident-response policies. Do not upload production logs to public repositories; use synthetic or sanitized samples.

## Tests

The unit tests use synthetic data and run offline:

```bash
python -m unittest -v
```
