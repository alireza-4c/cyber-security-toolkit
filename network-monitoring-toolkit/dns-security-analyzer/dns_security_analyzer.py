#!/usr/bin/env python3
"""Small, standard-library DNS configuration and email-authentication checker."""
from __future__ import annotations

import argparse
import ipaddress
import json
import random
import socket
import struct
import sys
from pathlib import Path

TYPES = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    if not name:
        raise ValueError("A DNS name is required")
    labels = name.split(".")
    out = bytearray()
    for label in labels:
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("Invalid DNS label length")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise ValueError("DNS name is too long")
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    end_offset = None
    jumps = 0
    while True:
        if cursor >= len(packet):
            raise ValueError("Truncated DNS name")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer >= len(packet) or jumps > 20:
                raise ValueError("Invalid DNS compression pointer")
            if end_offset is None:
                end_offset = cursor + 2
            cursor = pointer
            jumps += 1
            continue
        if length & 0xC0:
            raise ValueError("Unsupported DNS label encoding")
        cursor += 1
        if length == 0:
            return ".".join(labels), end_offset if end_offset is not None else cursor
        if length > 63 or cursor + length > len(packet):
            raise ValueError("Invalid or truncated DNS label")
        labels.append(packet[cursor:cursor + length].decode("ascii", "replace"))
        cursor += length


def parse_response(packet: bytes, expected_id: int) -> dict:
    if len(packet) < 12:
        raise ValueError("DNS response is shorter than its header")
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    if ident != expected_id:
        raise ValueError("DNS transaction ID mismatch")
    if not flags & 0x8000:
        raise ValueError("Packet is not a DNS response")
    if flags & 0x0200:
        raise ValueError("DNS response was truncated; retry using a TCP-capable resolver")
    offset = 12
    for _ in range(qd):
        _, offset = decode_name(packet, offset)
        offset += 4
        if offset > len(packet):
            raise ValueError("Truncated DNS question")
    records = []
    for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            owner, offset = decode_name(packet, offset)
            if offset + 10 > len(packet):
                raise ValueError("Truncated DNS resource record")
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            end = offset + rdlength
            if end > len(packet):
                raise ValueError("Truncated DNS record data")
            data = packet[offset:end]
            value = None
            if rtype == 1 and rdlength == 4:
                value = str(ipaddress.IPv4Address(data))
            elif rtype == 28 and rdlength == 16:
                value = str(ipaddress.IPv6Address(data))
            elif rtype in (2,):
                value, _ = decode_name(packet, offset)
            elif rtype == 15 and rdlength >= 3:
                preference = struct.unpack("!H", data[:2])[0]
                exchange, _ = decode_name(packet, offset + 2)
                value = {"preference": preference, "exchange": exchange}
            elif rtype == 16:
                chunks, pos = [], 0
                while pos < len(data):
                    size = data[pos]
                    pos += 1
                    if pos + size > len(data):
                        raise ValueError("Malformed TXT record")
                    chunks.append(data[pos:pos + size].decode("utf-8", "replace"))
                    pos += size
                value = "".join(chunks)
            records.append({"section": section, "name": owner, "type": rtype,
                            "ttl": ttl, "value": value})
            offset = end
    return {"rcode": flags & 0x000F, "records": records}


def system_nameserver() -> str:
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    except OSError:
        pass
    return "127.0.0.1"


def query(server: str, port: int, name: str, qtype: str, timeout: float) -> dict:
    ident = random.SystemRandom().randrange(0, 65536)
    question = encode_name(name) + struct.pack("!HH", TYPES[qtype], 1)
    packet = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, port))
        response, _ = sock.recvfrom(65535)
    parsed = parse_response(response, ident)
    parsed["rcode_name"] = RCODES.get(parsed["rcode"], f"RCODE_{parsed['rcode']}")
    return parsed


def analyze(domain: str, server: str, port: int = 53, timeout: float = 3.0) -> dict:
    domain = domain.rstrip(".")
    encode_name(domain)  # Validate before sending any packets.
    result = {"domain": domain, "resolver": server, "queries": {}, "findings": []}
    for label, name, qtype in (
        ("A", domain, "A"), ("AAAA", domain, "AAAA"),
        ("NS", domain, "NS"), ("MX", domain, "MX"),
        ("TXT", domain, "TXT"), ("DMARC", "_dmarc." + domain, "TXT"),
    ):
        try:
            result["queries"][label] = query(server, port, name, qtype, timeout)
        except (OSError, ValueError) as exc:
            result["queries"][label] = {"error": str(exc), "records": []}

    txt = [r["value"] for r in result["queries"]["TXT"].get("records", [])
           if r["section"] == "answer" and isinstance(r["value"], str)]
    dmarc = [r["value"] for r in result["queries"]["DMARC"].get("records", [])
             if r["section"] == "answer" and isinstance(r["value"], str)
             and r["value"].lower().startswith("v=dmarc1")]
    spf = [v for v in txt if v.lower().startswith("v=spf1")]
    if not spf:
        result["findings"].append({"severity": "info", "check": "SPF",
                                   "message": "No SPF TXT record was found at the domain apex."})
    elif len(spf) > 1:
        result["findings"].append({"severity": "warning", "check": "SPF",
                                   "message": "Multiple SPF records were found; publish only one SPF policy."})
    else:
        result["findings"].append({"severity": "info", "check": "SPF",
                                   "message": "An SPF record was found.", "record": spf[0]})
    if not dmarc:
        result["findings"].append({"severity": "warning", "check": "DMARC",
                                   "message": "No DMARC record was found at _dmarc." + domain})
    else:
        result["findings"].append({"severity": "info", "check": "DMARC",
                                   "message": "A DMARC record was found.", "records": dmarc})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect DNS records and basic SPF/DMARC presence.")
    parser.add_argument("domain", help="Domain you own or are authorized to assess")
    parser.add_argument("--server", default=system_nameserver(), help="DNS resolver IP (default: system resolver)")
    parser.add_argument("--port", type=int, default=53, help="DNS resolver UDP port (default: 53)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Per-query timeout in seconds (0.1–15)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()
    try:
        ipaddress.ip_address(args.server)
        if not 1 <= args.port <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        if not 0.1 <= args.timeout <= 15:
            raise ValueError("Timeout must be between 0.1 and 15 seconds")
        report = analyze(args.domain, args.server, args.port, args.timeout)
    except (ValueError, UnicodeError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"DNS security summary: {report['domain']} (resolver {args.server})")
        for kind, data in report["queries"].items():
            if "error" in data:
                print(f"\n{kind}: ERROR — {data['error']}")
                continue
            answers = [r["value"] for r in data["records"] if r["section"] == "answer"]
            print(f"\n{kind} [{data['rcode_name']}]:")
            for answer in answers:
                print(f"  {answer}")
            if not answers:
                print("  (no answer records)")
        print("\nFindings:")
        for finding in report["findings"]:
            print(f"  [{finding['severity'].upper()}] {finding['check']}: {finding['message']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
