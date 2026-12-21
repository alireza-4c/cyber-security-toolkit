# AWS Security Group Auditor

An offline, read-only Python utility for reviewing AWS `DescribeSecurityGroups` JSON exports. It highlights internet-routable ingress sources, unrestricted protocols, and exposure of commonly sensitive service ports.

## Checks
- IPv4 and IPv6 internet-wide ingress (`0.0.0.0/0`, `::/0`).
- Rules allowing every protocol and port.
- Public exposure of common management and data-service ports (SSH, RDP, WinRM, databases, caches, and search services).
- Private and loopback CIDRs are not treated as public sources.

## Usage
Python 3.9+, standard library only. Export the security groups using an authorized AWS inventory process, then run:

```bash
python aws_security_group_auditor.py sample_security_groups.json
python aws_security_group_auditor.py sample_security_groups.json --json
python -m unittest -v
```

Exit codes: 0 no high/critical findings, 1 high/critical findings, 2 input/parse error.

## Limitations
This is a heuristic review of a local export, not an AWS configuration assessment. It does not call AWS APIs, evaluate security-group references, prefix lists, routing tables, network ACLs, load balancers, reachability analyzer results, attached ENIs, account context, or effective exposure. AWS protocol/port semantics and CIDR reachability require contextual review. Egress is not audited. A clean report is not proof of safe exposure.

## Responsible use
Review only exports from accounts you own or are authorized to assess. Sample identifiers are synthetic; never commit production exports or account-sensitive metadata.
