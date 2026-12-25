# nftables Policy Auditor | ممیز سیاست nftables

An offline, read-only heuristic reviewer for text exports produced by `nft list ruleset`. It highlights permissive base-chain policies, any-source accepts, accepted management/data-service TCP ports, and wildcard interface selectors.

ابزاری آفلاین و فقط‌خواندنی برای بررسی متنی خروجی `nft list ruleset` است. این ابزار سیاست‌های پیش‌فرض permissive، پذیرش از هر مبدأ، پورت‌های حساس و انتخابگرهای wildcard رابط شبکه را برای بازبینی علامت‌گذاری می‌کند.

## Requirements
- Python 3.9+
- No third-party packages, network access, or root privileges for analysis.

## Export and run
```bash
sudo nft list ruleset > ruleset.txt
python nftables_policy_auditor.py ruleset.txt
python nftables_policy_auditor.py ruleset.txt --json > audit.json
python nftables_policy_auditor.py sample-ruleset.nft
python -m unittest -v
```
Exit codes: `0` no findings, `1` one or more findings, `2` input/encoding error.

## Scope and limitations
- Reads a local text file only. It never invokes `nft`, changes firewall state, opens sockets, or contacts a host.
- Detection is line-oriented and heuristic. It does not parse the full nftables grammar or resolve variables, named sets/maps, includes, jump/goto chains, priorities, interface state, NAT, or effective rule order.
- Risky tokens may be unreachable or constrained by other rules; split/generated rules may evade detection.
- Findings are review leads, not proof of internet exposure or a complete compliance assessment. Validate against the complete live ruleset and intended network design.

## Responsible use
Review only rulesets from systems you administer or are authorized to assess. Treat exported firewall configurations as sensitive operational data; redact internal addresses and identifiers before sharing. Do not apply the synthetic sample to production.

## فارسی
این پروژه هیچ تغییری در فایروال ایجاد نمی‌کند و فقط فایل متنی خروجی nftables را تحلیل می‌کند. خروجی قطعی نیست و جایگزین بررسی دستی نیست؛ زنجیره‌ها، set/mapها، ترتیب مؤثر قوانین و مسیر واقعی بسته‌ها باید جداگانه بررسی شوند.
