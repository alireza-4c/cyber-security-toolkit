# SSH Authentication Log Triage | تحلیل لاگ احراز هویت SSH

**EN:** An offline Python utility for triaging common OpenSSH authentication log lines. It counts failed and accepted authentications and invalid-user attempts, and flags repeated failures or a source IP associated with both failed and accepted events.

**FA:** ابزاری آفلاین با Python برای بررسی لاگ‌های رایج احراز هویت OpenSSH. تعداد ورودهای ناموفق و موفق و تلاش برای نام کاربری نامعتبر را می‌شمارد و تکرار خطا یا مشاهده هم‌زمان ورود ناموفق و موفق از یک IP را برای بررسی بیشتر مشخص می‌کند.

## Quick start | شروع سریع

```bash
python ssh_auth_triage.py sample_auth.log
python ssh_auth_triage.py sample_auth.log --threshold 3 --json
python -m unittest -v
```

No third-party packages or network access are required. The tool reads a local file only and never modifies it.

## Detection logic | منطق تشخیص

- Repeated failures: at least `--threshold` failed-password events from one source (default 5).
- Invalid-user probing: at least the threshold number of `Invalid user` events from one source.
- Failed and accepted events from one source: a high-priority review lead, **not proof of compromise**. Validate timestamps, NAT/shared egress, account context, MFA and surrounding telemetry.

## Example output | خروجی نمونه

```text
Lines: 7 | Failed: 5 | Accepted: 1 | Invalid user: 1
[MEDIUM] repeated_failed_auth 203.0.113.8: 5 failed authentication events from one source
[HIGH] failure_then_success_same_source 203.0.113.8: Failed and accepted authentication events share a source IP; validate chronology and context
```

## Limitations | محدودیت‌ها

- Regex-based parsing covers common OpenSSH messages, not every distribution, locale, journal format or custom PAM message.
- No timezone normalization, session correlation, NAT attribution, or determination that an accepted login is malicious.
- Shared VPN/NAT/proxy egress can combine unrelated users.
- Only common `Accepted password` and `Accepted publickey` and `Failed password` messages are recognized.

## Responsible use | استفاده مسئولانه

Use only with logs you own or are authorized to review. Logs may contain usernames, IP addresses and operational metadata; redact before sharing. Findings are investigation leads, not incident conclusions.
