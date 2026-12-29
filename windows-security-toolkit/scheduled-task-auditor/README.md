# Windows Scheduled Task Auditor

**English | فارسی**

A small, offline and read-only triage utility for normalized Windows Task Scheduler exports. It highlights enabled tasks that launch script-capable utilities, reference URLs/UNC paths, use encoded PowerShell arguments, or combine SYSTEM privileges with script-capable actions.

## Quick start

```bash
python task_auditor.py sample_tasks.json
python task_auditor.py sample_tasks.json --json
python -m unittest -v
```

Input is JSON with a `tasks` array. Each task may contain `name`, boolean `enabled`, `principal`, and an `actions` array of `command` and `arguments` objects. Normalize task metadata through an approved local collection process and sanitize it before sharing.

## Scope and limitations

- Reads only the supplied JSON; it does not query Task Scheduler, execute actions, decode payloads, change tasks, or contact networks.
- Findings are triage heuristics, not proof of maliciousness. Legitimate administrative tasks often use PowerShell or SYSTEM.
- It does not evaluate XML triggers, COM handlers, binary signatures, file ACLs, environment expansion, or full command-line semantics.
- Encoded PowerShell is flagged, never decoded or executed.

## Responsible use

Use only on systems you own or are authorized to assess. Avoid publishing hostnames, usernames, paths, command arguments, or task names that reveal private infrastructure. Validate findings with operational context.

---

# ممیز وظایف زمان‌بندی‌شده ویندوز

ابزاری سبک، آفلاین و فقط‌خواندنی برای بررسی خروجی نرمال‌شده Task Scheduler ویندوز است. وظایف فعالِ اجراکننده ابزارهای اسکریپتی، دارای ارجاع URL یا مسیر UNC، دارای آرگومان Encoded PowerShell و ترکیب اجرای اسکریپت با حساب SYSTEM را برای بررسی بیشتر علامت‌گذاری می‌کند.

## اجرای سریع

```bash
python task_auditor.py sample_tasks.json
python task_auditor.py sample_tasks.json --json
python -m unittest -v
```

ورودی باید یک آرایه `tasks` در JSON داشته باشد. هر وظیفه می‌تواند شامل `name`، مقدار بولی `enabled`، مقدار `principal` و آرایه `actions` با فیلدهای `command` و `arguments` باشد. داده‌ها را فقط از سیستم مجاز جمع‌آوری کنید و پیش از اشتراک‌گذاری، اطلاعات حساس را پاک‌سازی کنید.

## دامنه و محدودیت‌ها

- فقط فایل JSON داده‌شده را می‌خواند؛ به Task Scheduler متصل نمی‌شود، فرمانی اجرا نمی‌کند، payload را decode نمی‌کند و تنظیمی را تغییر نمی‌دهد.
- قوانین مبتنی بر heuristic هستند؛ استفاده از PowerShell یا SYSTEM به‌تنهایی نشانه بدافزار نیست.
- Triggerها، COM Handlerها، امضای باینری، ACL فایل‌ها و معنای کامل خط فرمان را تحلیل نمی‌کند.
- PowerShell رمزگذاری‌شده فقط علامت‌گذاری می‌شود و هرگز اجرا یا decode نمی‌شود.

## استفاده مسئولانه

فقط روی سامانه‌های متعلق به خود یا دارای مجوز بررسی کنید. نام میزبان، نام کاربری، مسیرها و آرگومان‌های حساس را پیش از انتشار گزارش حذف کنید. هر یافته باید با زمینه عملیاتی اعتبارسنجی شود.
