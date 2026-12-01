#!/usr/bin/env python3
"""A small TCP connect scanner for systems you own or are authorized to test.

This tool performs ordinary TCP connection attempts. It does not exploit services,
evade detection, or scan address ranges.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import socket
import sys
from typing import Iterable


def parse_ports(spec: str) -> list[int]:
    """Parse comma-separated ports and ranges, e.g. '22,80,443,8000-8010'."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise argparse.ArgumentTypeError("empty port item")
        if "-" in part:
            pieces = part.split("-", 1)
            if len(pieces) != 2:
                raise argparse.ArgumentTypeError(f"invalid range: {part}")
            try:
                start, end = (int(value) for value in pieces)
            except ValueError as exc:
                raise argparse.ArgumentTypeError(f"invalid range: {part}") from exc
            if start > end:
                raise argparse.ArgumentTypeError(f"range start exceeds end: {part}")
            values = range(start, end + 1)
        else:
            try:
                values = (int(part),)
            except ValueError as exc:
                raise argparse.ArgumentTypeError(f"invalid port: {part}") from exc
        for port in values:
            if not 1 <= port <= 65535:
                raise argparse.ArgumentTypeError(f"port out of range: {port}")
            ports.add(port)
            if len(ports) > 4096:
                raise argparse.ArgumentTypeError("maximum 4096 unique ports per scan")
    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")
    return sorted(ports)


def resolve_target(target: str) -> str:
    """Resolve a hostname to one IPv4 or IPv6 address."""
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        try:
            return socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)[0][4][0]
        except socket.gaierror as exc:
            raise ValueError(f"cannot resolve target {target!r}: {exc}") from exc


def check_port(target_ip: str, port: int, timeout: float) -> tuple[int, bool]:
    """Return whether a TCP connection to target_ip:port succeeds."""
    try:
        with socket.create_connection((target_ip, port), timeout=timeout):
            return port, True
    except (OSError, TimeoutError):
        return port, False


def scan(target: str, ports: Iterable[int], timeout: float = 0.5,
         workers: int = 64) -> list[int]:
    target_ip = resolve_target(target)
    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(check_port, target_ip, port, timeout) for port in ports]
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Basic TCP connect scanner (authorized systems only)."
    )
    parser.add_argument("target", help="single hostname or IP address")
    parser.add_argument("-p", "--ports", type=parse_ports, default=parse_ports("1-1024"),
                        help="ports/ranges, e.g. 22,80,443,8000-8010 (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5,
                        help="connection timeout in seconds (default: 0.5)")
    parser.add_argument("-w", "--workers", type=int, default=64,
                        help="parallel workers, 1-100 (default: 64)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0.05 <= args.timeout <= 5:
        parser.error("timeout must be between 0.05 and 5 seconds")
    if not 1 <= args.workers <= 100:
        parser.error("workers must be between 1 and 100")
    try:
        target_ip = resolve_target(args.target)
        print(f"Target: {args.target} ({target_ip})")
        print(f"Ports: {len(args.ports)} | Timeout: {args.timeout}s | Workers: {args.workers}")
        print("Scanning...")
        opened = scan(target_ip, args.ports, args.timeout, args.workers)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print("\nOpen TCP ports:")
    if opened:
        for port in opened:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            print(f"  {port}/tcp  {service}")
    else:
        print("  None detected")
    print(f"\nCompleted. {len(opened)} open port(s) found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
