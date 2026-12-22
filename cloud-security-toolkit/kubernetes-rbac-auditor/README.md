# Kubernetes RBAC Auditor

Offline auditor for Kubernetes Role, ClusterRole, RoleBinding, and ClusterRoleBinding objects exported as JSON. No cluster credentials or third-party Python packages are required.

## Checks
- Wildcard verbs, resources, and API groups in RBAC rules.
- Bindings to the built-in `cluster-admin` ClusterRole.
- Bindings that include the broad `system:authenticated` or `system:unauthenticated` groups.

## Usage
```bash
python kubernetes_rbac_auditor.py sample_rbac.json
python -m unittest -v
```

Exit code is 0 when no findings are produced, 1 when findings exist, and 2 for input/JSON errors.

## Scope
The tool evaluates only the supplied JSON objects. It does not query a live cluster, resolve aggregated ClusterRoles, calculate effective permissions across all bindings, or parse YAML/Helm/Kustomize. Findings require context review; a wildcard or cluster-admin grant is not automatically proof of exploitation.

---

# ممیز RBAC کوبرنتیز

ابزار آفلاین برای بررسی آبجکت‌های `Role`، `ClusterRole`، `RoleBinding` و `ClusterRoleBinding` در خروجی JSON کوبرنتیز. برای اجرا به دسترسی کلاستر یا کتابخانه جانبی نیاز ندارد.

## موارد بررسی
- دسترسی‌های Wildcard در verbs، resources و apiGroups
- اتصال نقش داخلی `cluster-admin`
- اتصال گروه‌های گسترده `system:authenticated` و `system:unauthenticated`

## اجرا
```bash
python kubernetes_rbac_auditor.py sample_rbac.json
python -m unittest -v
```

کد خروجی ۰ یعنی یافته‌ای وجود ندارد، ۱ یعنی یافته امنیتی ثبت شده و ۲ یعنی خطای ورودی یا JSON.

## محدودیت‌ها
ابزار فقط آبجکت‌های JSON ورودی را تحلیل می‌کند؛ به کلاستر زنده متصل نمی‌شود، نقش‌های تجمیعی را resolve نمی‌کند، مجوز مؤثر حاصل از تمام Bindingها را محاسبه نمی‌کند و YAML/Helm/Kustomize را نمی‌خواند. هر یافته باید با توجه به معماری و نیاز عملیاتی بررسی شود.
