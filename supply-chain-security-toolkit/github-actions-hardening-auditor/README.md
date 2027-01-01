# GitHub Actions Hardening Auditor

**EN** — An offline, read-only heuristic checker for GitHub Actions workflow YAML. It flags `pull_request_target`, `write-all`, action references not pinned to a full 40-character commit SHA, persisted checkout credentials, selected untrusted event expressions interpolated directly in `run`, and missing explicit permissions.

**FA — ممیز امن‌سازی GitHub Actions**

این ابزار یک بررسی‌کننده آفلاین و فقط‌خواندنی برای فایل‌های YAML مربوط به GitHub Actions است. مواردی مانند `pull_request_target`، مجوز `write-all`، اکشن‌های Pin نشده به SHA کامل، نگهداری اعتبارنامه‌های checkout، استفاده مستقیم از برخی داده‌های غیرقابل‌اعتماد رویداد در `run` و نبود تعریف صریح مجوزها را علامت‌گذاری می‌کند.

## Usage / اجرا

```bash
python github_actions_auditor.py .github/workflows/ci.yml
python github_actions_auditor.py sample-workflow.yml --json
python -m unittest -v
```

Exit codes: `0` no heuristic findings, `1` findings present, `2` input error.

## Scope and limitations / دامنه و محدودیت‌ها

- Reads one local workflow file; never contacts GitHub, executes workflow steps, or changes repository settings.
- Uses regular-expression heuristics, not a complete YAML parser or GitHub Actions evaluator. Aliases, anchors, folded scalars, reusable workflows, composite actions, expressions assembled across lines, and job-level permission inheritance may be missed or misclassified.
- A SHA pin is not proof that an action is trustworthy. Review provenance, release source, permissions, and updates.
- Missing permissions at the workflow level may be overridden by job-level declarations; inspect the full workflow before acting.

- فقط یک فایل محلی را می‌خواند و هیچ Workflow یا فرمانی را اجرا نمی‌کند.
- تحلیل مبتنی بر الگوهای متنی است، نه Parser کامل YAML یا موتور ارزیابی GitHub Actions؛ احتمال خطای مثبت و منفی وجود دارد.
- Pin کردن SHA به‌تنهایی معتبر بودن کد اکشن را تضمین نمی‌کند.

## Responsible use / استفاده مسئولانه

Run against workflows you own or are authorized to review. Treat findings as review leads, not proof of exploitability. Validate changes in a test repository and apply least privilege without breaking required deployment operations.

فقط Workflowهایی را بررسی کنید که مالک آن هستید یا مجوز بررسی آن‌ها را دارید. یافته‌ها سرنخ بازبینی‌اند، نه اثبات آسیب‌پذیری. تغییرات را ابتدا در مخزن آزمایشی اعتبارسنجی کنید.
