# Cisco ACL Policy Auditor

A small, offline Python utility that reviews a **local text export** of Cisco IOS-style IPv4 access-control-list (ACL) entries and highlights a few high-value policy patterns.

## What it checks

- Explicit `permit ip any any` rules.
- Permit rules containing an unrestricted `any` source or destination.
- Permit rules using common cleartext or administrative destination ports: FTP (21), Telnet (23), HTTP (80), RDP (3389), and VNC (5900).
- Entries outside the supported syntax subset are marked for manual review rather than silently treated as safe.

## What it does not do

This is a heuristic text auditor, **not a complete Cisco IOS parser**. It does not resolve object-groups, named ports, sequence/order semantics, interface direction, route reachability, NAT, IPv6 ACLs, or the effective policy on a live device. It does not connect to devices or modify configurations. Findings require human validation.

## Requirements

- Python 3.9+
- Standard library only; no third-party dependencies.

## Usage

From this directory:

```bash
python acl_policy_auditor.py sample_acl.txt
python acl_policy_auditor.py sample_acl.txt --format json
python -m unittest -v
```

To audit your own configuration, export the relevant ACL section to a text file and pass its path:

```bash
python acl_policy_auditor.py ./edge-in-acl.txt
```

## Example output

The supplied sample contains an unrestricted IPv4 permit rule and a Telnet permit rule. The auditor reports these as high/medium risk patterns and recommends narrowing the policy or replacing insecure management protocols.

## Safe workflow

1. Export the ACL from a device you administer or are authorized to assess.
2. Remove secrets, customer data, and unrelated configuration before analysis.
3. Run the auditor against the local text file.
4. Review each reported line in its full ACL context, including rule order and interface direction.
5. Validate proposed changes in a lab or change-controlled process before deployment.

## Limitations

- Only common IOS-style `permit/deny protocol source wildcard destination wildcard` entries are inspected.
- Port checks use explicit `eq <number>` tokens and do not resolve service names or ranges.
- A rule can be risky or harmless depending on surrounding entries and topology; this tool does not infer that context.
- A clean report is not a security certification.

## License

MIT — consistent with the repository's top-level license.
