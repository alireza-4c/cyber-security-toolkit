# Subnet Calculator (IPv4 & IPv6)

A small, read-only command-line utility that calculates subnet boundaries and address capacity from CIDR notation. It uses only Python's standard library and sends **no packets**.

## Features

- IPv4 and IPv6 CIDR parsing
- Network address, prefix length, total address count and host range
- IPv4 netmask, wildcard mask and broadcast address
- Private/global address-space indicators
- Human-readable or JSON output
- Strict validation option

## Requirements

- Python 3.9 or newer
- No third-party packages

## Installation

Clone the repository, then enter this folder:

```bash
git clone https://github.com/alireza-4c/cyber-security-toolkit.git
cd cyber-security-toolkit/network-monitoring-toolkit/subnet-calculator
python --version
```

No installation step is required.

## Usage

Calculate an IPv4 /24:

```bash
python subnet_calculator.py 192.168.10.0/24
```

Example output:

```text
Network               : 192.168.10.0/24
IP version            : 4
Prefix length         : 24
Netmask               : 255.255.255.0
Wildcard mask         : 0.0.0.255
Total addresses       : 256
Usable hosts          : 254
First host            : 192.168.10.1
Last host             : 192.168.10.254
Broadcast             : 192.168.10.255
Private range         : True
Global address space  : False
```

Calculate IPv6 and emit JSON:

```bash
python subnet_calculator.py 2001:db8::/64 --json
```

Reject a CIDR value whose address contains host bits:

```bash
python subnet_calculator.py 192.168.10.25/24 --strict
```

Without `--strict`, host bits are normalized to the containing network. With `--strict`, they cause a validation error and exit status 2.

## Important fields and behavior

| Field / option | Meaning |
|---|---|
| `cidr` | Required IPv4 or IPv6 address/prefix, such as `10.0.0.0/8` |
| `--strict` | Require the supplied address to be the network address |
| `--json` | Emit structured JSON for scripts and automation |
| `total_addresses` | All addresses in the prefix |
| `usable_hosts` | Conventional IPv4 host count (network and broadcast excluded for prefixes shorter than /31); IPv6 reports the full address count |
| `first_host`, `last_host` | First and last values returned by Python's `ipaddress.hosts()`; /31 and /32 IPv4 special cases follow Python's standard behavior |
| `netmask`, `wildcard_mask`, `broadcast` | IPv4-only fields; null in JSON for IPv6 |

For IPv6, the utility deliberately does not label an address as a broadcast address because IPv6 has no broadcast mechanism.

## Tests

Run the built-in unit tests:

```bash
python -m unittest -v
```

The tests cover IPv4 /24 boundaries, normalization, strict validation, IPv6, and the IPv4 /31 point-to-point case.

## Safety and limitations

- This is an offline calculator: it performs no DNS lookups, network connections, scans, or configuration changes.
- It does not determine whether an address is actually assigned, reachable, routed, or permitted by a firewall.
- Use calculated ranges only for networks you own or are explicitly authorized to administer.
- Address classification follows Python's `ipaddress` implementation and may evolve with Python's address registries.

## License

MIT (see the repository-level LICENSE).
