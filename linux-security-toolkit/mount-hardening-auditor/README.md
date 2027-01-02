# Linux Mount Hardening Auditor

**English | فارسی**

## English

An offline, read-only checker for selected Linux mount options. It consumes a JSON export from `findmnt` and reviews `/tmp`, `/var/tmp`, and `/dev/shm` for `nodev`, `nosuid`, and `noexec`. A read-write root mount is informational only.

### Usage

```bash
findmnt --json --output TARGET,SOURCE,FSTYPE,OPTIONS > mounts.json
python3 mount_hardening_auditor.py mounts.json
python3 mount_hardening_auditor.py sample-findmnt.json --json
python3 -m unittest -v
```

Exit codes: `0` no selected findings; `1` findings present; `2` invalid input or read error.

### Scope and limitations

- Reads only supplied JSON; it does not inspect or change the live system.
- Checks exact targets `/tmp`, `/var/tmp`, and `/dev/shm`; it does not infer bind mounts or parent/child mount relationships.
- Does not evaluate systemd mount units, fstab intent, container namespaces, filesystem-specific semantics, or effective options across all mount layers.
- A missing option is a review signal, not proof of exploitability. Validate service compatibility before remediation; `noexec` can break legitimate workflows.

### Responsible use

Use exports from systems you administer or are authorized to assess. Review results with the system owner before changing mount options. Do not publish production mount inventories if they reveal private paths or infrastructure details.

## فارسی

این ابزار یک ممیز آفلاین و فقط‌خواندنی برای بررسی تعدادی از گزینه‌های امنیتی Mount در لینوکس است. ورودی آن خروجی JSON دستور `findmnt` است و گزینه‌های `nodev`، `nosuid` و `noexec` را برای مسیرهای `/tmp`، `/var/tmp` و `/dev/shm` بررسی می‌کند. قابل‌نوشتن بودن Mount ریشه صرفاً به‌صورت اطلاع‌رسانی نمایش داده می‌شود.

### اجرا

```bash
findmnt --json --output TARGET,SOURCE,FSTYPE,OPTIONS > mounts.json
python3 mount_hardening_auditor.py mounts.json
python3 mount_hardening_auditor.py sample-findmnt.json --json
python3 -m unittest -v
```

کد خروجی: `0` بدون یافته منتخب؛ `1` وجود یافته؛ `2` ورودی نامعتبر یا خطای خواندن.

### محدوده و محدودیت‌ها

- فقط JSON داده‌شده را می‌خواند و سیستم زنده را بررسی یا تغییر نمی‌دهد.
- فقط سه مسیر مشخص را بررسی می‌کند و رابطه bind mountها یا ساختار والد/فرزند را تحلیل نمی‌کند.
- فایل‌های fstab، واحدهای systemd، namespace کانتینرها و معنای اختصاصی هر فایل‌سیستم را ارزیابی نمی‌کند.
- نبود یک گزینه، نشانه‌ای برای بازبینی است و به‌تنهایی اثبات‌کننده آسیب‌پذیری نیست. پیش از اعمال `noexec` سازگاری سرویس‌ها را بررسی کنید.

### استفاده مسئولانه

فقط از خروجی سامانه‌هایی استفاده کنید که مالک آن هستید یا مجوز ارزیابی آن‌ها را دارید. پیش از تغییر Mount Options با مالک سرویس هماهنگ کنید و اطلاعات مسیرهای خصوصی زیرساخت را منتشر نکنید.
