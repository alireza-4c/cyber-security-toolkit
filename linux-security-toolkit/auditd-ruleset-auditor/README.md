# Linux auditd Ruleset Auditor

**Offline | Read-only | Python standard library**

A static-analysis utility for one exported Linux audit.rules file. It checks selected watches on identity and privilege files, an architecture-qualified execve rule, time-change syscall coverage, and the immutable-mode directive.

## Features
- Reads a local file only; never invokes auditctl or changes host state.
- Understands common -w, -p, -S, -F, and -e forms.
- Reports HIGH / MEDIUM / LOW findings with remediation guidance.
- Human-readable and JSON output; sample ruleset and offline unit tests.

## Requirements
Python 3.10+. No third-party dependencies.

## Usage
Run from this directory:
```bash
python3 auditd_ruleset_auditor.py sample-audit.rules
python3 auditd_ruleset_auditor.py sample-audit.rules --json
python3 auditd_ruleset_auditor.py sample-audit.rules --fail-on-findings
python3 -m unittest -v
```

Pass a locally exported rules file to review a real configuration. The utility does not change the file or running audit configuration.

## Checks
| Area | Expected signal | Severity |
|---|---|---|
| Identity, sudo and SSH files | -w PATH -p wa for selected paths | HIGH |
| Process execution | execve with architecture filter | MEDIUM |
| Time changes | adjtimex, settimeofday, clock_settime | MEDIUM |
| Immutable mode | -e 2 | LOW |

## Limitations
This is static text analysis, not a query of effective kernel audit state. It does not resolve rules.d includes, ordering, duplicates, architecture completeness, kernel capabilities, daemon status, syntax validity, event retention, forwarding, or tamper protection. Findings mean the supplied text did not match supported patterns; they are not proof of host exposure or compliance failure.

## Responsible use
Review only rulesets you are authorized to assess. Validate changes in a test environment and follow organizational change control. Do not blindly append rules to production systems.

---

# ابزار ممیزی قواعد Linux auditd

**آفلاین | فقط‌خواندنی | کتابخانه استاندارد Python**

این ابزار یک فایل خروجی از قواعد auditd لینوکس را به‌صورت ایستا بررسی می‌کند. مواردی مانند ثبت تغییرات فایل‌های هویتی و دسترسی، قاعده اجرای پردازه با فیلتر معماری، syscallهای تغییر زمان و immutable mode بررسی می‌شوند.

## قابلیت‌ها
- فقط فایل محلی را می‌خواند؛ هیچ دستوری روی سیستم اجرا نمی‌کند.
- الگوهای متداول -w، -p، -S، -F و -e را بررسی می‌کند.
- یافته‌ها را با سطح اهمیت و پیشنهاد اصلاح گزارش می‌دهد.
- خروجی متنی و JSON، نمونه آفلاین و تست واحد دارد.

## پیش‌نیاز و اجرا
Python نسخه 3.10 یا جدیدتر؛ بدون وابستگی جانبی.

```bash
python3 auditd_ruleset_auditor.py sample-audit.rules
python3 auditd_ruleset_auditor.py sample-audit.rules --json
python3 -m unittest -v
```

برای ممیزی سرور، فایل قواعد را با روش مورد تأیید سازمان Export کرده و مسیر آن را به ابزار بدهید. ابزار تنظیمات زنده سیستم را تغییر نمی‌دهد.

## موارد بررسی
- مانیتورینگ تغییرات فایل‌های passwd، shadow، group، gshadow، sudoers و تنظیمات SSH.
- وجود قاعده execve همراه فیلتر معماری.
- پوشش syscallهای مرتبط با تغییر زمان.
- وجود دستور -e 2 برای immutable mode.

## محدودیت‌ها
ابزار وضعیت واقعی Kernel یا سرویس auditd را استعلام نمی‌کند و فقط متن یک فایل را تحلیل می‌کند. فایل‌های Include، ترتیب بارگذاری، وضعیت daemon، صحت نهایی قواعد، نگهداری و ارسال لاگ‌ها بررسی نمی‌شوند. یافته‌ها باید با مستندات توزیع لینوکس و سیاست سازمان تطبیق داده شوند و معادل ارزیابی قطعی انطباق نیستند.

## استفاده مسئولانه
فقط فایل‌هایی را بررسی کنید که مجوز ممیزی آن‌ها را دارید. تغییرات را ابتدا در محیط آزمایشی اعتبارسنجی کنید و فرآیند مدیریت تغییر سازمان را رعایت کنید. از افزودن کورکورانه قواعد به سرور عملیاتی خودداری کنید.
