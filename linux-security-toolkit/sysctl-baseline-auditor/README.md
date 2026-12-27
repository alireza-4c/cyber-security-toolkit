# Linux sysctl Baseline Auditor

**English | فارسی**

## Purpose
An offline, read-only Python utility that checks a single sysctl.conf-style file against a small defensive baseline. It highlights missing or mismatched kernel/network settings without changing host configuration or invoking `sysctl`.

## Features
- Checks 10 selected kernel and IPv4 controls.
- Reports missing and mismatched values with severity and rationale.
- Supports human-readable and JSON output.
- Uses only the Python standard library; includes synthetic sample data and unit tests.

## Quick start
```bash
python3 sysctl_baseline_auditor.py sample-sysctl.conf
python3 sysctl_baseline_auditor.py sample-sysctl.conf --json
python3 -m unittest -v
```
Exit status: 0 means no findings; 1 means findings or parse warnings; argparse/input errors use its standard non-zero exit.

## Example
A missing `kernel.dmesg_restrict` or `fs.suid_dumpable` setting is reported with the expected value and remediation rationale. Review every proposed value against the role of the host before applying it.

## Scope and limitations
- Reads exactly one local file. It does not enumerate `/etc/sysctl.d`, parse distribution-specific precedence, process systemd-sysctl ordering, or inspect live kernel values.
- It does not resolve interface-specific wildcard settings, kernel-version support, container namespaces, or application dependencies.
- The baseline is intentionally small and opinionated. For example, disabling IP forwarding is inappropriate for routers, and reverse-path filtering can disrupt asymmetric routing.
- It is a review aid, not a compliance certification or proof of effective runtime state.

## Responsible use
Use only on systems you administer or are authorized to assess. This tool is strictly read-only; it never runs privileged commands or writes configuration. Back up files and test changes in a maintenance window. Validate effective settings separately with the platform's native tools.

---

## فارسی

### هدف
ابزار ممیزی آفلاین و فقط‌خواندنی برای بررسی یک فایل با قالب `sysctl.conf` در برابر مجموعه‌ای محدود از تنظیمات دفاعی لینوکس است. این ابزار مقدارهای مفقود یا مغایر را گزارش می‌کند و هیچ تغییری در سیستم اعمال نمی‌کند.

### قابلیت‌ها
- بررسی ۱۰ کنترل منتخب شبکه و کرنل
- گزارش تنظیمات مفقود و مقدارهای مغایر همراه با شدت و دلیل
- خروجی متنی و JSON
- بدون وابستگی خارجی و دارای داده نمونه و تست آفلاین

### اجرا
```bash
python3 sysctl_baseline_auditor.py sample-sysctl.conf
python3 sysctl_baseline_auditor.py sample-sysctl.conf --json
python3 -m unittest -v
```

کد خروجی صفر یعنی موردی پیدا نشده؛ کد یک یعنی یافته یا هشدار تجزیه وجود دارد.

### محدودیت‌ها
ابزار فقط یک فایل را می‌خواند و ترتیب واقعی فایل‌های `sysctl.d`، تنظیمات زنده کرنل، namespaceها، پشتیبانی نسخه کرنل و وابستگی سرویس‌ها را بررسی نمی‌کند. مقدار پیشنهادی برای همه سرورها مناسب نیست؛ برای نمونه غیرفعال‌کردن IP forwarding روی روتر درست نیست و rp_filter ممکن است در مسیریابی نامتقارن مشکل ایجاد کند.

### استفاده مسئولانه
فقط روی سامانه‌های تحت مدیریت یا دارای مجوز استفاده کنید. ابزار هیچ دستور privileged اجرا نمی‌کند و فایلی را تغییر نمی‌دهد. پیش از اعمال هر تنظیم، از فایل پشتیبان بگیرید و اثر آن را در محیط آزمایش بررسی کنید.
