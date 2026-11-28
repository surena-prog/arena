# دریافت و تست بیلدهای GitHub

## دانلود از PR / Actions

1. PR را باز کنید و از بخش **Checks** وارد workflow با نام **Go** شوید؛ یا در تب **Actions → Go** آخرین run مربوط به شاخه/PR را باز کنید.
2. پس از سبزشدن تست‌ها، jobهای **Package** برای هر معماری فایل قابل‌دانلود می‌سازند.
3. در پایین صفحهٔ run، بخش **Artifacts**، بستهٔ مناسب را دانلود کنید. برای دانلود artifact ممکن است ورود به GitHub لازم باشد.
4. ZIP بیرونیِ artifact گیتهاب را باز کنید. داخل آن آرشیو اصلی و فایل هم‌نام با پسوند `.sha256` قرار دارد. سپس آرشیو اصلی را استخراج کنید.

| Artifact | فایل اصلی | کاربرد |
| --- | --- | --- |
| `zed-linux-amd64` | `zed-linux-amd64.tar.gz` | لینوکس x86-64 |
| `zed-linux-arm64` | `zed-linux-arm64.tar.gz` | لینوکس ARM64 |
| `zed-windows-amd64` | `zed-windows-amd64.zip` | ویندوز x86-64 |
| `zed-windows-arm64` | `zed-windows-arm64.zip` | ویندوز ARM64 |
| `zed-android-arm64` | `zed-android-arm64.tar.gz` | باینری CLI آزمایشی Android ARM64؛ **نه APK/VPN app** |

بسته شامل `zed` / `zed.exe`، فایل `config.example.json`، راهنماها، مثال‌های config بومی backend، `BUILD-INFO.json` و `SHA256SUMS` است. باینری xray/sing-box و هیچ اعتبارنامهٔ node داخل آن نیست.
Artifactها ۱۴ روز نگهداری می‌شوند (در محدودهٔ تنظیمات مخزن). برای بیلد تازه، commit جدید روی PR باعث اجرای دوباره می‌شود؛ پس از قرارگرفتن workflow روی شاخهٔ پیش‌فرض، از **Run workflow** هم می‌توان استفاده کرد. این‌ها snapshot آزمایشی‌اند، نه GitHub Release رسمی یا فایل امضاشده.

## بررسی checksum

قبل از استخراج آرشیو اصلی، در لینوکس و از پوشهٔ حاوی آرشیو و فایل checksum:

```sh
sha256sum -c zed-linux-amd64.tar.gz.sha256
```

داخل پوشهٔ استخراج‌شده هم می‌توانید `sha256sum -c SHA256SUMS` را اجرا کنید.
در PowerShell برای ویندوز:

```powershell
Get-FileHash .\zed-windows-amd64.zip -Algorithm SHA256
Get-Content .\zed-windows-amd64.zip.sha256
```

دو مقدار hash را مقایسه کنید. checksum برای تشخیص خرابی/تغییر فایل است؛ امضای ناشر یا تضمین امنیت فایل نیست. منبع workflow و commit را هم بررسی کنید.

## تست سریع Linux

پس از استخراج، وارد پوشهٔ بسته شوید:

```sh
./zed version
./zed capabilities
./zed check -config config.example.json
./zed socks -listen 127.0.0.1:1080 -config config.example.json
```

اگر ابزار استخراج شما بیت اجرایی را نگه نداشته است، ابتدا `chmod +x ./zed` اجرا کنید.
در ترمینال دوم:

```sh
curl --http1.1 --proxy socks5h://127.0.0.1:1080 https://example.com/
```

سپس پروکسی SOCKS5 مرورگر را روی `127.0.0.1:1080` تنظیم کنید. برای توقف از Ctrl-C استفاده کنید.
موفقیت این تست صرفاً اتصال پایه را نشان می‌دهد، نه اثبات عبور از DPI در همهٔ اپراتورها.

## تست سریع Windows

در PowerShell و داخل پوشهٔ استخراج‌شده:

```powershell
.\zed.exe version
.\zed.exe capabilities
.\zed.exe check -config .\config.example.json
.\zed.exe socks -listen 127.0.0.1:1080 -config .\config.example.json
```

در پنجرهٔ دوم (از `curl.exe` استفاده کنید، نه alias قدیمی PowerShell):

```powershell
curl.exe --http1.1 --proxy socks5h://127.0.0.1:1080 https://example.com/
```

بیلدها فعلاً code-sign نشده‌اند؛ ممکن است ویندوز برای فایل ناشناخته هشدار بدهد. hash و منبع را بررسی کنید؛ تنظیمات امنیتی سیستم را برای اجرای آزمایش کورکورانه غیرفعال نکنید.

## Android

artifact اندروید فقط یک executable خط‌فرمان ARM64 است. این پروژه هنوز APK، رابط گرافیکی، JNI، VpnService، TUN یا مسیر نصب عمومی برای کاربران اندروید ندارد. اجرای فایل به محیط، محل بسته‌بندی و محدودیت‌های OS وابسته است؛ cross-build موفق اثبات اجرای آن روی گوشی نیست. برای تست معمول مرورگر/دسکتاپ فعلاً بستهٔ Linux یا Windows مناسب‌تر است.

## تست managed backend

اگر باینری xray معتبر را جداگانه نصب کرده‌اید (مسیر نمونه را با مسیر واقعی خود جایگزین کنید):

```sh
./zed socks -config config.example.json -listen 127.0.0.1:1080 \
  -backend xray -backend-bin /opt/xray/xray \
  -backend-config examples/xray-socks-direct.json -via 127.0.0.1:1081
```

برای sing-box گزینهٔ `-backend sing-box` و مثال متناظر را انتخاب کنید. این مثال‌ها SOCKS به **direct** هستند و node تونل ندارند. برای اطلاعات احراز هویت، نحوهٔ بررسی config و محدودیت‌های نظارت پردازش، [backend.md](backend.md) را بخوانید.

## گزارش نتیجه

برای گزارش مشکل، سیستم‌عامل/معماری، خروجی `zed version`، commit در `BUILD-INFO.json`، دستور اجرا با حذف اطلاعات حساس، مرحلهٔ خطا و مقایسهٔ اتصال مستقیم با مسیر Zed را ارسال کنید. config واقعی node، کلید خصوصی، UUID، رمز عبور و log حساس backend را در issue/PR منتشر نکنید.

این نسخه فقط ترافیک TCP برنامه‌هایی را پوشش می‌دهد که از SOCKS عبور می‌کنند. UDP/QUIC، DNS مستقل برنامه، interception بومی و handshake بیرونی تونل backend تحت پوشش این مرحله نیستند. هیچ تست میدانی روی شبکه‌های ایران به صرف سبزشدن Actions انجام نمی‌شود.

## ساخت همین بسته‌ها در سیستم توسعه

Go نصب‌شده، Git و Python **3.11+** لازم‌اند؛ بسته‌بندی وابستگی pip ندارد:

```sh
python3 scripts/package.py --os linux --arch amd64
python3 scripts/package.py --os windows --arch amd64
python3 scripts/package.py --os android --arch arm64
```

خروجی در `dist/` (خارج از Git) است. نام نسخهٔ پیش‌فرض `snapshot-<commit>` است؛ `--version` قابل‌تنظیم است. اطلاعات نسخه، commit، زمان UTC، Go و معماری در بسته ثبت می‌شود؛ `source_state=dirty` یعنی هنگام ساخت، تغییر commit‌نشده وجود داشته است. بیلدهای Actions از checkout همان run ساخته می‌شوند؛ در PR، commit ممکن است synthetic merge گیتهاب باشد، نه صرفاً HEAD شاخه.
