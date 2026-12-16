# DHCP Snooping Auditor | ممیز پیکربندی DHCP Snooping

**Offline, read-only switch-port posture review / بررسی آفلاین و فقط‌خواندنی وضعیت پورت سوئیچ**

## English

This small Python utility reviews a normalized CSV export of switch interfaces and flags common DHCP-snooping and edge-port hardening gaps. It does not connect to devices or change configuration.

### Checks
- DHCP snooping marked disabled in the exported interface/VLAN scope.
- Trusted access ports (potential rogue-DHCP exposure).
- Untrusted uplinks/trunks (legitimate server replies may be blocked).
- Access ports missing PortFast and/or BPDU Guard.

### Run
Requires Python 3.9+; standard library only.

```bash
python dhcp_snooping_auditor.py sample_switch_ports.csv
python dhcp_snooping_auditor.py sample_switch_ports.csv --json
python -m unittest -v
```

Exit codes: 0 = no findings; 1 = findings; 2 = input/schema error.

CSV headers: `interface,role,dhcp_snooping,trusted,portfast,bpdu_guard`. Boolean values accept yes/no, true/false, 1/0, enabled/disabled. Roles: access, uplink, trunk.

### Limitations
The CSV is a deliberately normalized input contract, not a vendor-native configuration parser. The tool cannot verify actual VLAN coverage, DHCP server placement, relay behavior, platform-specific command semantics, or whether trust boundaries are correct. A finding is a review prompt, not proof of exploitability. Validate against the live switch configuration and network design.

## فارسی

این ابزار پایتونی، خروجی CSV نرمال‌شده از وضعیت اینترفیس‌های سوئیچ را به‌صورت آفلاین بررسی می‌کند و برخی ضعف‌های رایج DHCP Snooping و ایمن‌سازی پورت‌های Edge را گزارش می‌دهد. ابزار به تجهیزات متصل نمی‌شود و هیچ تغییری در تنظیمات ایجاد نمی‌کند.

### موارد بررسی
- غیرفعال بودن DHCP Snooping در محدوده ثبت‌شده پورت/VLAN.
- Trusted بودن پورت Access؛ ریسکی برای پذیرش پاسخ DHCP غیرمجاز.
- Untrusted بودن Uplink یا Trunk؛ احتمال مسدود شدن پاسخ DHCP سرور مجاز.
- نبود PortFast یا BPDU Guard روی پورت Access.

### اجرا
نیازمند Python 3.9 یا بالاتر و بدون وابستگی خارجی است.

```bash
python dhcp_snooping_auditor.py sample_switch_ports.csv
python dhcp_snooping_auditor.py sample_switch_ports.csv --json
python -m unittest -v
```

کد خروجی: صفر یعنی موردی یافت نشد؛ یک یعنی یافته وجود دارد؛ دو یعنی خطای ورودی یا ساختار CSV.

ستون‌های CSV باید دقیقاً شامل `interface,role,dhcp_snooping,trusted,portfast,bpdu_guard` باشند. مقادیر بولی yes/no، true/false، 1/0 و enabled/disabled پذیرفته می‌شوند. نقش پورت یکی از access، uplink یا trunk است.

### محدودیت‌ها
ورودی ابزار یک قالب CSV نرمال‌شده است و parser مستقیم تنظیمات برندهای مختلف نیست. پوشش واقعی VLANها، محل DHCP Server، عملکرد Relay، معنای دستورات در هر پلتفرم و صحت طراحی مرز اعتماد را تأیید نمی‌کند. هر یافته صرفاً نشانه‌ای برای بازبینی است و اثبات آسیب‌پذیری محسوب نمی‌شود؛ نتیجه را با تنظیمات زنده سوئیچ و مستندات طراحی شبکه تطبیق دهید.

## Responsible use | استفاده مسئولانه

Use only with switch data you own or are authorized to review. Prefer sanitized exports and synthetic samples. Do not publish production topology, customer identifiers, or sensitive configuration.  
فقط از داده تجهیزاتی استفاده کنید که مالک آن هستید یا مجوز بررسی آن را دارید. خروجی‌های پاک‌سازی‌شده و نمونه‌های ساختگی را ترجیح دهید و اطلاعات زیرساخت یا مشتری را منتشر نکنید.
