# Offline TLS Posture Auditor

**English | فارسی**

A small, read-only Python utility that evaluates previously collected TLS inspection reports. It does not scan hosts, open sockets, or perform a TLS handshake. It is designed for offline review of exported inventory data.

ابزاری کوچک و فقط‌خواندنی با Python برای ارزیابی گزارش‌های از پیش جمع‌آوری‌شده TLS. این ابزار میزبان‌ها را اسکن نمی‌کند، Socket باز نمی‌کند و Handshake انجام نمی‌دهد؛ کاربرد آن ممیزی آفلاین داده‌های خروجی ابزارهای موجود است.

## Checks | بررسی‌ها

- Legacy TLS 1.0/1.1 versions | نسخه‌های قدیمی TLS 1.0 و 1.1
- Expired and soon-to-expire certificates | گواهی‌های منقضی یا نزدیک به انقضا
- Weak cipher-name markers (for example 3DES, RC4, NULL, EXPORT) | نشانه‌های نام Cipher ضعیف
- Legacy MD5/SHA-1 signature names | الگوریتم‌های امضای قدیمی MD5/SHA-1
- Missing Subject Alternative Name data | نبود اطلاعات SAN
- Recorded hostname or chain verification failures | شکست ثبت‌شده در اعتبارسنجی نام میزبان یا زنجیره گواهی

Findings are heuristics based on the supplied fields, not a fresh cryptographic validation.

یافته‌ها بر اساس فیلدهای ورودی و قواعد ساده تولید می‌شوند و جایگزین اعتبارسنجی رمزنگاری یا بررسی زنده گواهی نیستند.

## Requirements | پیش‌نیازها

- Python 3.10+
- No third-party packages | بدون نیاز به کتابخانه جانبی

## Input format | قالب ورودی

Provide one JSON object or an array of objects. Required fields: `host`, `tls_version`, `cipher`, and `not_after` (ISO-8601 date/time). Optional fields: `signature_algorithm`, `subject_alt_names` (array), `hostname_verified`, and `chain_verified`.

یک Object یا آرایه JSON ارائه کنید. فیلدهای ضروری: `host`، `tls_version`، `cipher` و `not_after` با قالب تاریخ ISO-8601 هستند. سایر فیلدها اختیاری‌اند.

## Quick start | شروع سریع

Run against the included offline sample:

```bash
python tls_posture_auditor.py --input sample_tls_reports.json
```

Machine-readable output:

```bash
python tls_posture_auditor.py --input sample_tls_reports.json --json
```

Change the certificate-expiry warning window to 14 days:

```bash
python tls_posture_auditor.py --input sample_tls_reports.json --days 14
```

Run unit tests:

```bash
python -m unittest -v
```

## Example output | نمونه خروجی

```text
legacy.example.test: 2 finding(s)
[HIGH] LEGACY_TLS_VERSION: Legacy protocol reported: TLSv1.1
[HIGH] WEAK_SIGNATURE: Legacy signature algorithm reported: sha1WithRSAEncryption
```

Exact output depends on the current date and the supplied report.

خروجی دقیق به تاریخ اجرای برنامه و محتوای گزارش بستگی دارد.

## Limitations | محدودیت‌ها

- This tool trusts the supplied inspection results; it does not verify certificates or negotiate TLS itself.
- Cipher checks are name-based heuristics and may need updates as standards evolve.
- It does not parse raw scanner output, PEM files, PCAPs, or browser data; normalize source data to the documented JSON schema first.
- It does not assess HSTS, OCSP, revocation, key size, certificate transparency, or application-layer behavior.
- Missing optional verification fields are not treated as failures; explicit `false` values are flagged.
- Expiry dates without timezone information are interpreted as UTC.

- ابزار به داده‌های گزارش ورودی اعتماد می‌کند و گواهی را مستقلاً اعتبارسنجی نمی‌کند.
- بررسی Cipher بر اساس نام و از نوع Heuristic است.
- خروجی خام اسکنر، فایل PEM، PCAP یا داده مرورگر مستقیماً پشتیبانی نمی‌شود؛ ابتدا داده را به Schema مستند تبدیل کنید.
- HSTS، OCSP، ابطال گواهی، اندازه کلید و Certificate Transparency بررسی نمی‌شوند.
- نبود فیلدهای اختیاری به‌عنوان خطا تلقی نمی‌شود؛ فقط مقدار صریح `false` هشدار تولید می‌کند.
- تاریخ بدون منطقه زمانی، UTC در نظر گرفته می‌شود.

## Responsible use | استفاده مسئولانه

Use reports collected from systems you own or are explicitly authorized to assess. Treat hostnames and findings as potentially sensitive operational data. Do not publish private inventories or certificate metadata without permission.

فقط از گزارش سامانه‌هایی استفاده کنید که مالک آن هستید یا مجوز ارزیابی آن‌ها را دارید. نام میزبان‌ها و یافته‌ها ممکن است داده عملیاتی حساس باشند؛ بدون مجوز آن‌ها را منتشر نکنید.

## License

MIT; see the repository root [LICENSE](../../LICENSE).
