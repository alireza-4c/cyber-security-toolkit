# Windows Endpoint Baseline Auditor

**Read-only Windows configuration snapshot + offline baseline evaluation.**  
**ممیزی خط مبنای امنیتی ویندوز با جمع‌آوری فقط‌خواندنی و تحلیل آفلاین**

## English

This project separates collection from evaluation:

1. `collect_windows_baseline.ps1` reads selected local Windows security settings and emits JSON. It does not change configuration.
2. `windows_endpoint_baseline_auditor.py` evaluates that JSON offline and labels each check `PASS`, `REVIEW`, or `UNKNOWN`.

### Checks

- SMBv1 feature state (enabled is a review item)
- LLMNR policy (enabled is a review item; absent policy follows the Windows default)
- Remote Desktop Network Level Authentication (NLA)
- User Account Control (UAC)
- Microsoft Defender real-time protection
- Windows Firewall Domain, Private, and Public profiles

A missing or unreadable value is `UNKNOWN`, never silently treated as secure.

### Usage

On the Windows endpoint, in PowerShell:

```powershell
.\collect_windows_baseline.ps1 | Set-Content -Encoding utf8 .\snapshot.json
```

Copy the JSON snapshot to a system with Python 3.9+ and run:

```bash
python windows_endpoint_baseline_auditor.py sample_snapshot.json
python windows_endpoint_baseline_auditor.py sample_snapshot.json --json
python -m unittest -v
```

No third-party Python packages are required. The sample snapshot is synthetic.

## فارسی

این پروژه جمع‌آوری اطلاعات را از تحلیل جدا می‌کند:

1. اسکریپت `collect_windows_baseline.ps1` تنظیمات منتخب امنیتی ویندوز را فقط می‌خواند و خروجی JSON تولید می‌کند؛ هیچ تغییری در سیستم اعمال نمی‌کند.
2. ابزار `windows_endpoint_baseline_auditor.py` فایل JSON را به‌صورت آفلاین تحلیل می‌کند و برای هر بررسی یکی از وضعیت‌های `PASS`، `REVIEW` یا `UNKNOWN` را گزارش می‌دهد.

### موارد بررسی‌شده

- وضعیت قابلیت SMBv1؛ فعال بودن آن نیازمند بازبینی است.
- سیاست LLMNR؛ فعال بودن آن نیازمند بازبینی است. در نبود Policy، مقدار پیش‌فرض ویندوز لحاظ می‌شود.
- الزام Network Level Authentication برای Remote Desktop
- فعال بودن User Account Control
- Real-time Protection در Microsoft Defender
- فعال بودن پروفایل‌های Domain، Private و Public در Windows Firewall

اگر مقداری قابل خواندن نباشد یا در Snapshot وجود نداشته باشد، نتیجه `UNKNOWN` خواهد بود و به‌اشتباه امن فرض نمی‌شود.

### اجرا

در ویندوز و PowerShell:

```powershell
.\collect_windows_baseline.ps1 | Set-Content -Encoding utf8 .\snapshot.json
```

سپس فایل JSON را به محیط دارای Python 3.9 یا بالاتر منتقل و اجرا کنید:

```bash
python windows_endpoint_baseline_auditor.py sample_snapshot.json
python windows_endpoint_baseline_auditor.py sample_snapshot.json --json
python -m unittest -v
```

نیازی به نصب کتابخانه جانبی Python نیست و داده نمونه کاملاً ساختگی است.

## Limitations / محدودیت‌ها

- This is a focused baseline helper, not a complete CIS/Microsoft Security Compliance Toolkit assessment.
- Registry and cmdlet availability, Windows edition, policy precedence, and permissions can affect collection. Review `UNKNOWN` values manually.
- The LLMNR default assumption applies when the policy value is absent; domain GPO and other policy sources should be checked separately.
- A `PASS` means only that the collected value matches this project's expectation; it is not proof that the endpoint is secure.
- No remediation, registry writes, service changes, network scans, or remote collection are performed.
- این ابزار جایگزین ارزیابی کامل CIS یا Microsoft Security Compliance Toolkit نیست. نتیجه `PASS` صرفاً تطابق مقدار جمع‌آوری‌شده با انتظار این ابزار را نشان می‌دهد و تضمین امنیت سیستم نیست.

## Responsible use / استفاده مسئولانه

Run the collector only on Windows systems you own or are explicitly authorized to assess. Review the JSON before sharing it; hostnames and configuration details may be sensitive. The project is read-only and intended for defensive administration and authorized security assessments.
