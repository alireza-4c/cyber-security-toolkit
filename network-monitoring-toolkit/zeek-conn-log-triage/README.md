# Zeek Connection Log Triage | تحلیل اولیه لاگ اتصال Zeek

**Offline, read-only heuristics for spotting unusual connection fan-out and regular outbound sessions.**
**ابزار آفلاین و فقط‌خواندنی برای شناسایی ارتباطات پرتعداد و نشست‌های خروجی با فواصل زمانی منظم.**

## Features | قابلیت‌ها
- Detects sources contacting many unique destination IPs (possible scanning or unusual fan-out).
- Detects sources using many unique destination ports.
- Flags repeated source/destination/port/protocol sessions with unusually regular intervals (a weak beaconing signal).
- Human-readable or JSON output; configurable thresholds; Python standard library only.
- شناسایی مقصدهای متعدد، تنوع غیرعادی پورت و نشست‌های تکرارشونده با فاصله منظم؛ خروجی متنی یا JSON و بدون وابستگی خارجی.

## Input format | ورودی
Export Zeek `conn.log` to CSV with at least: `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `conn_state`. Extra columns are ignored. The timestamp may be Unix seconds or ISO-8601.
لاگ conn.log را به CSV تبدیل کنید. ستون‌های بالا الزامی‌اند و ستون‌های اضافی نادیده گرفته می‌شوند.

## Usage | اجرا
```bash
python zeek_conn_triage.py sample_conn.csv
python zeek_conn_triage.py sample_conn.csv --fanout 3 --ports 18 --beacon-min 5 --jitter 2.5 --json
python -m unittest -v
```
Exit codes: `0` no findings, `1` heuristic findings, `2` invalid input/file error.

## Limitations | محدودیت‌ها
- Expects normalized CSV; it is not a full parser for Zeek's native TSV format.
- No payload inspection, reputation lookup, DNS correlation, NAT attribution, or asset context.
- Proxies, monitoring, software updates, and load balancers can produce benign alerts.
- Unix timestamps use the host's local timezone. Normalize timestamps consistently.
- Thresholds are heuristics, not calibrated detection rules. Validate with surrounding telemetry.
- این ابزار parser کامل TSV اصلی Zeek نیست؛ تحلیل payload، reputation، DNS/NAT و زمینه دارایی را انجام نمی‌دهد. رفتار عادی هم ممکن است هشدار ایجاد کند؛ یافته‌ها را با شواهد تکمیلی اعتبارسنجی کنید.

## Responsible use | استفاده مسئولانه
Use only logs you are authorized to process. Sanitize personal/customer data before sharing reports. This tool reads local files only; it sends no traffic, modifies no logs, and blocks no connections.
فقط لاگ‌های مجاز را تحلیل کنید و پیش از اشتراک‌گذاری، داده‌های حساس را ناشناس‌سازی کنید. ابزار فقط فایل محلی را می‌خواند و ترافیکی ارسال یا تغییری در شبکه ایجاد نمی‌کند.
