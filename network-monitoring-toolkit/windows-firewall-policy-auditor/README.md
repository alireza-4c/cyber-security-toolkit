# Windows Firewall Policy Auditor | ممیز سیاست‌های فایروال ویندوز

**English:** Offline, read-only heuristic review of a normalized Windows Defender Firewall rule export.  
**فارسی:** ابزار آفلاین و فقط‌خواندنی برای بررسی قواعد خروجی فایروال Windows Defender و شناسایی دسترسی‌های ورودی بیش‌ازحد باز.

## Features | قابلیت‌ها
- Detects inbound allow rules with unrestricted remote addresses or local ports.
- Highlights RDP (3389) and SMB (445) exposed to any remote address.
- Reports broad profile/program scope; supports text and JSON output.
- بدون اتصال شبکه، تغییر تنظیمات فایروال یا نیاز به کتابخانه جانبی.

## Requirements & usage | پیش‌نیاز و اجرا
Python 3.9+; standard library only.
```bash
python firewall_policy_auditor.py sample_firewall_rules.csv
python firewall_policy_auditor.py sample_firewall_rules.csv --json
python -m unittest -v
```
On Windows, export the active policy (read-only) using PowerShell:
```powershell
.\\export_firewall_rules.ps1 -OutputPath .\\firewall-rules.csv
python .\\firewall_policy_auditor.py .\\firewall-rules.csv
```

## CSV schema | ساختار CSV
Required columns: `Name, DisplayName, Enabled, Direction, Action, Profile, LocalAddress, RemoteAddress, Protocol, LocalPort, RemotePort, Program, Service`. The included PowerShell exporter produces this normalized schema.

## Findings & limitations | یافته‌ها و محدودیت‌ها
Findings are heuristics, not proof of reachability or exploitability. The tool does not evaluate effective policy precedence, GPO merge behavior, IPsec, interface types, NAT, routing, upstream firewalls, or the actual network path. Validate findings against effective policy and business requirements before remediation.

## Responsible use | استفاده مسئولانه
Use only on systems and firewall exports you own or are authorized to review. Treat exports as sensitive infrastructure data and sanitize before sharing. The tool is read-only and does not remediate rules automatically.
