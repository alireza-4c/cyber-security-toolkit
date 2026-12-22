# Sudoers Policy Auditor

A small, read-only, offline heuristic checker for local sudoers text. It highlights patterns that deserve a manual least-privilege review; it does not parse or validate the complete sudoers grammar.

## Checks
- `NOPASSWD:` command specifications.
- `Defaults ... !authenticate` settings.
- Broad `ALL=(ALL[:ALL]) ALL`-style administrative grants.
- Wildcards in command specifications.

## Usage
```bash
python sudoers_policy_auditor.py sample_sudoers
python -m unittest -v
```

Exit codes: 0 no findings, 1 one or more findings, 2 input error. Findings include source line numbers.

## Important limitations
This is intentionally a heuristic, not a full sudoers parser. It does not resolve `@include` / `#include`, directory fragments, aliases, negation semantics, host/user/runas matching, LDAP/SSSD policy, Defaults precedence, or effective privileges. It may miss risky constructs or flag context-dependent rules. Always validate with `visudo -c` on the target system and review effective policy using approved administrative procedures.

## Responsible use
Use only on configuration files you own or are authorized to assess. The tool never modifies files, invokes sudo, or changes privileges.

---

# ممیز سیاست Sudoers

ابزاری کوچک، آفلاین و فقط‌خواندنی برای بررسی ابتدایی متن فایل sudoers. این ابزار الگوهای پرریسک را برای بازبینی دستی اصل حداقل دسترسی مشخص می‌کند؛ parser کامل دستور زبان sudoers نیست.

## موارد بررسی
- گزینه `NOPASSWD:`
- تنظیمات `Defaults ... !authenticate`
- مجوزهای مدیریتی گسترده مانند `ALL=(ALL:ALL) ALL`
- استفاده از Wildcard در تعریف فرمان‌ها

## اجرا
```bash
python sudoers_policy_auditor.py sample_sudoers
python -m unittest -v
```

کد خروجی: صفر بدون یافته، یک در صورت وجود یافته و دو در صورت خطای ورودی. شماره خط هر یافته نمایش داده می‌شود.

## محدودیت‌های مهم
این ابزار تحلیل‌گر ابتکاری است و دستور زبان کامل sudoers را پیاده‌سازی نمی‌کند. فایل‌های include، aliasها، منطق negation، تطبیق کاربر/میزبان/runas، سیاست‌های LDAP/SSSD و تقدم Defaults را resolve نمی‌کند. ممکن است برخی موارد را از دست بدهد یا هشدار وابسته به زمینه تولید کند. برای اعتبارسنجی نهایی از `visudo -c` روی سیستم هدف و رویه‌های مجاز مدیریتی استفاده کنید.

## استفاده مسئولانه
فقط فایل‌هایی را بررسی کنید که مالک آن‌ها هستید یا مجوز ارزیابی‌شان را دارید. ابزار فایل را تغییر نمی‌دهد، sudo را اجرا نمی‌کند و سطح دسترسی را تغییر نمی‌دهد.
