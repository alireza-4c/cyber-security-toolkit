# Kubernetes NetworkPolicy Auditor

**English | فارسی**

An offline, read-only heuristic auditor for Kubernetes NetworkPolicy JSON exports. It highlights empty peer selectors, all-address CIDRs, unrestricted port entries, namespace-wide pod selectors, and explicit default-deny policies.

ابزار آفلاین و فقط‌خواندنی برای ممیزی فایل JSON مربوط به Kubernetes NetworkPolicy است. انتخابگرهای باز، CIDRهای عمومی، قوانین باز روی پورت‌ها، انتخاب همه Podهای یک Namespace و سیاست‌های منع پیش‌فرض را برجسته می‌کند.

## Usage | راهنمای اجرا

```bash
python k8s_networkpolicy_auditor.py sample-networkpolicies.json
python k8s_networkpolicy_auditor.py sample-networkpolicies.json --json
python -m unittest -v
```

Input must be a Kubernetes object or List containing NetworkPolicy objects. Use only exports from clusters you are authorized to assess.

ورودی باید یک شیء Kubernetes یا List شامل NetworkPolicyها باشد. فقط خروجی کلاسترهایی را بررسی کنید که مجوز ارزیابی آن‌ها را دارید.

## Scope and limitations | محدوده و محدودیت‌ها

- Reads local JSON only; no Kubernetes API, network access, credentials, or cluster mutation.
- Heuristic checks only. It does not evaluate CNI implementation, policy union semantics across all policies, namespace labels, named-port resolution, service meshes, or runtime packet paths.
- Findings are review leads, not proof of exposure or isolation.

- فقط JSON محلی را می‌خواند؛ به API کلاستر وصل نمی‌شود و تغییری اعمال نمی‌کند.
- رفتار کامل CNI، ترکیب تمام Policyها، Labelهای Namespace، پورت‌های نام‌گذاری‌شده یا مسیر واقعی Packet را محاسبه نمی‌کند.
- یافته‌ها سرنخ ممیزی هستند، نه اثبات قطعی دسترسی یا ایزوله‌بودن.

## Responsible use | استفاده مسئولانه

Treat exported manifests as potentially sensitive. Do not commit production manifests, secrets, tokens, private addresses, or customer data. Review findings with cluster and application owners before changing policy.

Manifestهای واقعی ممکن است حساس باشند. Secret، Token، آدرس خصوصی یا داده مشتری را منتشر نکنید. پیش از تغییر Policy، یافته‌ها را با مسئول کلاستر و برنامه بررسی کنید.

## Sample | نمونه

`sample-networkpolicies.json` contains synthetic data only.
