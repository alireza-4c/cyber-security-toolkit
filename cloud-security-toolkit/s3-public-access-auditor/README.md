# S3 Public Access Auditor | ممیز دسترسی عمومی S3

**EN:** An offline, read-only Python utility that reviews an exported Amazon S3 bucket policy and Public Access Block configuration for public principals and incomplete block settings. It makes no AWS API calls and changes nothing.

**FA:** ابزار پایتونی آفلاین و فقط‌خواندنی برای بررسی خروجی JSON سیاست Bucket در Amazon S3 و تنظیمات Public Access Block؛ بدون اتصال به AWS و بدون اعمال تغییر.

## Features | قابلیت‌ها
- Detects Allow statements with wildcard/public principals and highlights sensitive S3 actions.
- Checks all four Public Access Block flags and treats missing configuration as requiring review.
- Supports policy as an object or JSON-encoded string; text and JSON reports.
- تشخیص مجوزهای عمومی، بررسی چهار پرچم مسدودسازی دسترسی عمومی و گزارش متنی/JSON.

## Usage | اجرا
```bash
python s3_public_access_auditor.py sample-export.json
python s3_public_access_auditor.py sample-export.json --json
python -m unittest -v
```
Provide a local JSON export shaped like sample-export.json. Collect it through your approved AWS process; do not put credentials, account secrets, or customer data in this repository.

## Scope and limitations | محدوده و محدودیت‌ها
This is a heuristic review of supplied JSON only. It does not query AWS, evaluate every IAM condition, ACL, access point, organization policy, cross-account trust, encryption, or effective authorization path. It may flag public statements whose conditions constrain access; manually validate condition keys and the complete resource context. Absence of findings is not proof of privacy.

این ابزار فقط داده ارائه‌شده را بررسی می‌کند؛ ACLها، Access Pointها، شرط‌های IAM به‌صورت کامل، سیاست سازمانی و مسیر مؤثر مجوزدهی را ارزیابی نمی‌کند. نتیجه بدون یافته به معنی تضمین خصوصی‌بودن Bucket نیست.

## Responsible use | استفاده مسئولانه
Use only exports from accounts you own or are explicitly authorized to assess. Review findings with the cloud owner before changing production settings. This tool is read-only and intentionally has no remediation or network functionality.

فقط از خروجی حساب‌هایی استفاده کنید که مالک آن هستید یا مجوز ارزیابی آن را دارید. پیش از هر تغییر در محیط عملیاتی، یافته‌ها را با مسئول سرویس بررسی کنید.
