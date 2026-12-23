# Windows Authentication Event Triage

**Offline, read-only triage for exported Windows Security authentication events.** It highlights repeated failed logons (4625), successful logons (4624) from the same source, and account lockouts (4740).

## Windows export

Run in an elevated PowerShell session on a system whose Security log you are authorised to inspect. The included exporter reads named EventData XML fields rather than hard-coded property indexes. It does not change audit policy or system state.

```powershell
.\\export_security_events.ps1 -Days 1 -Output .\\security-auth.csv
```

Validate the resulting CSV against representative event XML on your Windows build. Some event versions may omit fields or use different event data names. The sample CSV is synthetic.

## Run (Python 3.9+)

```bash
python windows_auth_triage.py sample_events.csv
python windows_auth_triage.py security-auth.csv --threshold 8 --window-minutes 15 --output report.json
python -m unittest -v
```

Exit codes: `0` no heuristic findings, `1` findings present, `2` input/argument error. Defaults: five failures within a rolling ten-minute window.

## Detection logic

- Counts Event ID 4625 failures by source IP.
- Uses a rolling time window to detect bursts, not only total counts.
- Notes 4624 successes from a source that also produced failures; burst findings with same-source success are raised to high priority for review.
- Reports 4740 account-lockout events by target account.

## Limitations

- CSV field mapping depends on the export process; validate it against raw event XML.
- Same-source correlation does not prove a successful login followed the failures or that an attack succeeded.
- NAT, proxies, shared workstations, missing IP values, event forwarding delays and incomplete audit policy can distort results.
- Does not inspect logon session context, domain-controller replication, MFA, geolocation, or endpoint telemetry.
- Thresholds are triage heuristics, not universal detection rules. Tune for the environment and investigate surrounding events.

## Responsible use

Use only logs you are authorised to access. Sanitise usernames, hostnames and IP addresses before sharing reports. Do not commit production logs or personal data. This tool reads a local CSV and makes no network connections or system changes.

## فارسی

این ابزار فایل CSV خروجی رویدادهای امنیتی ویندوز را به‌صورت آفلاین بررسی می‌کند. تمرکز آن بر رویدادهای ورود ناموفق `4625`، ورود موفق `4624` و قفل‌شدن حساب `4740` است. افزایش تعداد خطاها در پنجره زمانی شناور و وجود ورود موفق از همان IP را برای بررسی بیشتر علامت‌گذاری می‌کند.

- **دامنه اجرا:** فقط فایل محلی CSV؛ بدون اتصال شبکه و بدون تغییر تنظیمات ویندوز.
- **پیش‌نیاز:** Python 3.9 یا بالاتر.
- **محدودیت مهم:** نام فیلدهای EventData ممکن است بین نسخه‌ها متفاوت باشد؛ ستون‌های خروجی را با XML رویداد واقعی تطبیق دهید.
- **تفسیر:** خروجی یک سرنخ تحلیلی است، نه اثبات حمله یا موفقیت مهاجم. NAT، پراکسی و لاگ ناقص می‌توانند نتیجه را تغییر دهند.
- **مسئولیت استفاده:** فقط لاگ‌هایی را تحلیل کنید که مجوز دسترسی به آن‌ها را دارید و داده‌های حساس را پیش از انتشار حذف کنید.
