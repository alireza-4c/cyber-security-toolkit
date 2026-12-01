# TCP Port Scanner

A small Python 3 TCP connect scanner for **one host at a time**. It uses only the Python standard library.

## Legal and safe use

Use this tool only against systems you own or have explicit permission to assess. Scanning third-party systems without authorization may violate law, policy, or service terms. Start with a lab target such as `127.0.0.1` or a machine in your isolated test network.

## Run

```bash
python3 port_scanner.py 127.0.0.1
python3 port_scanner.py 192.0.2.10 --ports 22,80,443
python3 port_scanner.py localhost -p 1-1024 -t 0.8 -w 32
```

- `target`: one hostname or IP address; no CIDR/range scanning.
- `-p, --ports`: comma-separated ports and ranges. Default: `1-1024`. Maximum: 4096 unique ports.
- `-t, --timeout`: connection timeout from 0.05 to 5 seconds.
- `-w, --workers`: concurrent connection attempts from 1 to 100.

## Example output

```text
Target: 127.0.0.1 (127.0.0.1)
Ports: 3 | Timeout: 0.5s | Workers: 64
Scanning...

Open TCP ports:
  22/tcp  ssh
  8000/tcp  unknown

Completed. 2 open port(s) found.
```

The example is illustrative; actual results depend on services listening on the target.

## How it works

1. Resolves the hostname to an IP address.
2. Attempts a normal TCP connection to each selected port.
3. Treats a successful connection as open; timeouts/refusals are not reported as open.
4. Prints detected ports and their locally known service names.

This is a basic reachability check, not a vulnerability scanner. It does not identify software versions or exploit services.
