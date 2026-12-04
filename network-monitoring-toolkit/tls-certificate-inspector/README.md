# TLS Certificate Inspector

A small, standard-library Python utility that connects to **one explicitly selected TLS endpoint**, performs normal certificate and hostname verification, and reports certificate identity, issuer, DNS Subject Alternative Names (SANs), expiry, negotiated TLS version, and cipher.

ابزار سبک پایتون برای بررسی گواهی TLS یک مقصد مشخص است. اعتبارسنجی زنجیره گواهی و نام میزبان به‌صورت پیش‌فرض فعال می‌ماند؛ ابزار هیچ گزینه‌ای برای غیرفعال‌کردن آن ارائه نمی‌کند.

## Features

- Uses Python's `ssl.create_default_context()` (system trust store and hostname verification).
- Reports certificate Common Name, issuer, DNS SANs, expiration time, and remaining days.
- Reports negotiated TLS version and cipher suite.
- Supports custom TLS port, bounded connection timeout, and JSON output.
- Makes one connection to one host; no discovery, scanning, or certificate bypass.

## Requirements

- Python 3.9 or newer
- No third-party packages

## Installation

Clone the repository, then:

```bash
cd network-monitoring-toolkit/tls-certificate-inspector
python --version
```

## Usage

Inspect a domain on the default HTTPS port:

```bash
python tls_certificate_inspector.py example.com
```

Use a non-default TLS port and a 3-second timeout:

```bash
python tls_certificate_inspector.py mail.example.com --port 465 --timeout 3
```

Get JSON for scripts:

```bash
python tls_certificate_inspector.py example.com --json
```

Run the offline unit tests:

```bash
python -m unittest -v
```

## Parameters

| Parameter | Default | Description |
|---|---:|---|
| `host` | Required | One DNS hostname you are authorized to inspect; also used as TLS SNI and verification name. |
| `--port` | `443` | TCP port for the TLS service; valid range is 1–65535. |
| `--timeout` | `5` | Socket connection timeout in seconds; accepted range is greater than 0 and at most 60. |
| `--json` | Off | Emit a JSON object instead of key/value lines. |

## Understanding the output

- `subject_common_name`: certificate subject Common Name, when present. Modern hostname matching relies on SAN rather than CN.
- `subject_alt_names`: DNS SAN entries returned by the TLS library.
- `not_after_utc` / `days_until_expiry`: certificate expiry and approximate remaining lifetime.
- `certificate_verified`: true only after the default TLS context completed its verification successfully.
- `tls_version` / `cipher`: negotiated protocol version and cipher suite.

A successful handshake does not prove that the entire application is secure. This tool does not evaluate certificate transparency, revocation status, OCSP stapling, HTTP behavior, or every policy requirement.

## Safety and authorization

Use this utility only against a host and service you own or are explicitly authorized to assess. It makes a single TLS connection to the supplied host and port. Do not use it for bulk target lists or unsolicited third-party testing. The tool intentionally preserves normal certificate and hostname verification and does not provide an insecure/bypass mode.

## فارسی: نکات اجرایی

- فقط یک میزبان و یک پورت بررسی می‌شود؛ ابزار اسکن شبکه یا کشف میزبان نیست.
- نام دامنه برای SNI و بررسی تطابق نام گواهی استفاده می‌شود.
- خطاهای گواهی نامعتبر، نام میزبان نامنطبق و خطاهای اتصال به‌عنوان شکست بررسی گزارش می‌شوند.
- خروجی روزهای باقی‌مانده تا انقضا تقریبی است و جایگزین پایش چرخه عمر گواهی یا بررسی کامل PKI نیست.
- تنها روی سامانه‌های تحت مالکیت یا دارای مجوز صریح اجرا کنید.

## Tests

The unit tests use a synthetic certificate dictionary and do not open network connections.
