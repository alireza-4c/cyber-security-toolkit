#!/usr/bin/env python3
"""Read-only IPv4/IPv6 subnet calculator using Python's standard library."""
import argparse
import ipaddress
import json
import sys


def calculate(cidr: str, strict: bool = False) -> dict:
    """Return subnet facts for an IPv4 or IPv6 network."""
    network = ipaddress.ip_network(cidr, strict=strict)
    if network.version == 4:
        if network.prefixlen < 31:
            first = network.network_address + 1
            last = network.broadcast_address - 1
        else:
            first = network.network_address
            last = network.broadcast_address
    else:
        first = network.network_address if network.prefixlen >= 127 else network.network_address + 1
        last = network.broadcast_address
    result = {
        "input": cidr,
        "network": str(network),
        "version": network.version,
        "prefix_length": network.prefixlen,
        "netmask": str(network.netmask) if network.version == 4 else None,
        "wildcard_mask": str(network.hostmask) if network.version == 4 else None,
        "total_addresses": network.num_addresses,
        "usable_hosts": network.num_addresses - (2 if network.version == 4 and network.prefixlen < 31 else 0),
        "first_host": str(first) if first is not None else None,
        "last_host": str(last) if last is not None else None,
        "broadcast": str(network.broadcast_address) if network.version == 4 else None,
        "is_private": network.is_private,
        "is_global": network.is_global,
    }
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Calculate IPv4/IPv6 subnet details locally; no network traffic is sent."
    )
    parser.add_argument("cidr", help="CIDR network, e.g. 192.168.10.0/24 or 2001:db8::/64")
    parser.add_argument(
        "--strict", action="store_true",
        help="reject addresses with host bits set instead of normalizing to the network"
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = calculate(args.cidr, strict=args.strict)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        labels = [
            ("Network", "network"), ("IP version", "version"),
            ("Prefix length", "prefix_length"), ("Netmask", "netmask"),
            ("Wildcard mask", "wildcard_mask"), ("Total addresses", "total_addresses"),
            ("Usable hosts", "usable_hosts"), ("First host", "first_host"),
            ("Last host", "last_host"), ("Broadcast", "broadcast"),
            ("Private range", "is_private"), ("Global address space", "is_global"),
        ]
        for label, key in labels:
            if result[key] is not None:
                print(f"{label:22}: {result[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
