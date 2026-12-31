# Linux File Capability Auditor | ممیز قابلیت فایل‌های لینوکس

**EN** — An offline, read-only triage tool for text exported from `getcap -r`. It highlights selected high-impact Linux file capabilities and prints a human-readable or JSON report.

**FA** — ابزاری آفلاین و فقط‌خواندنی برای تحلیل خروجی متنی دستور `getcap -r`. قابلیت‌های حساس فایل‌های اجرایی را علامت‌گذاری کرده و گزارش متنی یا JSON می‌سازد.

## Usage | روش اجرا

```bash
# Run locally with sufficient read permissions; review output before sharing
getcap -r / 2>/dev/null > getcap-inventory.txt
python3 capability_auditor.py getcap-inventory.txt
python3 capability_auditor.py sample-getcap.txt --json
python3 -m unittest -v
```

The auditor itself reads only the supplied text file. It does not execute getcap, inspect the filesystem, change file attributes, or contact a network. Keep real inventories private because paths can reveal host layout.

خود ابزار فقط فایل متنی ورودی را می‌خواند و دستور getcap را اجرا نمی‌کند، فایل‌سیستم را پیمایش نمی‌کند، قابلیت‌ها را تغییر نمی‌دهد و ارتباط شبکه‌ای ندارد. موجودی واقعی را خصوصی نگه دارید؛ مسیرها ممکن است ساختار میزبان را افشا کنند.

## Detection scope | محدوده تشخیص

Flags selected capabilities: `cap_setuid`, `cap_setgid`, `cap_sys_admin`, `cap_dac_override`, `cap_dac_read_search`, `cap_sys_ptrace`, `cap_net_admin`, `cap_net_raw`, `cap_sys_module`, `cap_sys_chroot`, `cap_fowner`, and `cap_setfcap`.

موارد بالا به‌عنوان نقاط نیازمند بازبینی علامت‌گذاری می‌شوند. شدت، اولویت اولیه بر اساس نام capability است و حکم قطعی آسیب‌پذیری نیست.

## Limitations | محدودیت‌ها

- Parses common getcap text output; it is not a complete Linux privilege model.
- Does not resolve ownership, mode bits, package provenance, mount options, namespaces, service reachability, or exploitability.
- Capabilities outside the selected list are not reported; no findings is not proof of safety.
- Unusual paths or output formats may be counted as ignored lines.

- مالکیت، مجوزهای فایل، منشأ بسته، mount option، namespace و قابلیت بهره‌برداری بررسی نمی‌شوند.
- قابلیت‌های خارج از فهرست منتخب گزارش نمی‌شوند؛ نبود یافته به معنی امن‌بودن قطعی نیست.

## Responsible use | استفاده مسئولانه

Use only on systems you administer or are authorized to audit. Review findings with service owners before changing capabilities. Do not remove capabilities blindly: legitimate services may depend on them. Never publish inventories containing private paths.

فقط روی سامانه‌های تحت مدیریت یا دارای مجوز ممیزی استفاده کنید. پیش از تغییر capabilityها با مسئول سرویس هماهنگ کنید؛ حذف کورکورانه ممکن است سرویس‌های مجاز را مختل کند. موجودی مسیرهای خصوصی را منتشر نکنید.
