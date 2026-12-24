# File Integrity Auditor

Offline SHA-256 baseline and verification for a directory tree.

## Features
- Create a portable JSON baseline of regular files and SHA-256 digests.
- Report added, missing, and modified files without changing the target.
- Stream file contents in 1 MiB chunks; no third-party dependencies.
- Skip symbolic links and never follow directory symlinks.

## Usage
```bash
python file_integrity_auditor.py baseline ./important-data -o baseline.json
python file_integrity_auditor.py verify ./important-data baseline.json
python -m unittest -v
```

Exit codes: `0` = no differences, `1` = differences found, `2` = input/format error.

## Safe scope
The tool reads files under one explicitly supplied directory and writes only the requested baseline output. Verification is read-only. It makes no network connections and does not modify, delete, quarantine, or repair files. Symbolic links are skipped to avoid following paths outside the selected tree.

## Limitations
- SHA-256 detects content changes but does not prove who made them or when.
- A baseline is only trustworthy if it is created and stored securely; an attacker able to replace both data and baseline can evade comparison.
- Metadata such as ownership, permissions, ACLs, extended attributes, and hard-link identity is not included.
- Concurrent file changes during a scan can produce a mixed-time snapshot.
- This is a lightweight integrity checker, not a real-time monitor or forensic acquisition tool.

## Responsible use
Use only on directories you own or are authorized to inspect. Protect baseline files from unauthorized modification and store a trusted copy separately.

---

# ممیز یکپارچگی فایل

ابزار آفلاین برای ساخت baseline مبتنی بر SHA-256 و بررسی تغییرات فایل‌های یک پوشه.

## قابلیت‌ها
- ساخت baseline قابل‌حمل با فرمت JSON
- شناسایی فایل‌های اضافه‌شده، حذف‌شده و تغییرکرده
- پردازش فایل‌ها به‌صورت قطعه‌ای و بدون وابستگی جانبی
- رد کردن symbolic linkها و دنبال نکردن لینک پوشه‌ها

## اجرا
```bash
python file_integrity_auditor.py baseline ./important-data -o baseline.json
python file_integrity_auditor.py verify ./important-data baseline.json
python -m unittest -v
```

کد خروج: صفر یعنی بدون تغییر، یک یعنی اختلاف پیدا شده و دو یعنی خطای ورودی یا قالب.

## محدوده امن
ابزار فقط فایل‌های داخل پوشه‌ای را می‌خواند که صریحاً معرفی شده است. در حالت verify هیچ تغییری در فایل‌ها ایجاد نمی‌کند، ارتباط شبکه‌ای ندارد و فایل‌ها را حذف یا تعمیر نمی‌کند. لینک‌های نمادین برای جلوگیری از خروج از محدوده بررسی نمی‌شوند.

## محدودیت‌ها
- هش SHA-256 تغییر محتوا را تشخیص می‌دهد، اما زمان یا عامل تغییر را اثبات نمی‌کند.
- اگر مهاجم بتواند هم فایل‌ها و هم baseline را جایگزین کند، امکان دور زدن بررسی وجود دارد؛ baseline را جداگانه و امن نگهداری کنید.
- مالکیت، مجوزها، ACL، ویژگی‌های توسعه‌یافته و hard linkها بررسی نمی‌شوند.
- تغییر هم‌زمان فایل‌ها هنگام اسکن ممکن است snapshot یکپارچه‌ای ایجاد نکند.
- این ابزار جایگزین پایش بلادرنگ یا جمع‌آوری ادله جرم‌شناختی نیست.

## استفاده مسئولانه
فقط پوشه‌هایی را بررسی کنید که مالک آن هستید یا مجوز بررسی آن‌ها را دارید. از baseline در برابر تغییر غیرمجاز محافظت کنید.
