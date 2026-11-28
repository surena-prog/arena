# Zed DPI — هستهٔ آزمایشی Go

هسته‌ای ماژولار و بدون وابستگی خارجی برای شروع پروژهٔ DPI-bypass + proxy.
**این نسخه پایهٔ اجرایی و تست‌شدهٔ موتور DPI است، نه VPN کامل یا ابزار تضمین‌شده برای اینترنت ایران.**
پروفایل‌ها آزمایشی‌اند؛ هیچ تست میدانی روی اپراتورهای ایران انجام نشده است.

## وضعیت واقعی قابلیت‌ها

| بخش | وضعیت |
| --- | --- |
| پارس SNI در ClientHello تک‌رکوردی و Host در HTTP/1.x | پیاده‌سازی + تست |
| تقسیم ClientHello به دو TLS record بدون تغییر handshake | پیاده‌سازی + handshake واقعی در تست محلی |
| split در چند write و تغییر حروف Host/نام دامنه | پیاده‌سازی + تست |
| policy بر اساس دامنه، استثناها، پورت، L7، IPv4/IPv6 و CIDR | پیاده‌سازی؛ first-match-wins |
| split بستهٔ TCP و محاسبهٔ checksum در IPv4/IPv6 | کتابخانهٔ آفلاین؛ بدون ارسال بسته |
| ساخت decoy با TTL پایین و checksum نامعتبر | کتابخانهٔ آفلاین؛ بدون ارسال بسته |
| relay ثابت و ورودی SOCKS5 CONNECT، محدودیت اتصال، timeout، half-close و shutdown | پیاده‌سازی + تست انتهابه‌انتها |
| احراز هویت SOCKS5 و اتصال به backend SOCKS5 موجود | پیاده‌سازی + تست محلی؛ بدون fallback مستقیم |
| NFQueue / WinDivert / Android VpnService | فقط قرارداد آداپتور؛ هنوز پیاده‌سازی نشده |
| مدیریت پردازش xray / sing-box با config بومی موجود | پیاده‌سازی + تست با پردازش آزمایشی؛ آماده‌بودن SOCKS5، توقف و تشخیص خروج |
| تولید config پروتکل‌های VLESS/Trojan/Reality | هنوز پیاده‌سازی نشده؛ config بومی را کاربر فراهم می‌کند |
| WARP، DNS/DoH، QUIC، auto-probe و seqovl/TS fooling | هنوز پیاده‌سازی نشده |

`split` روی socket مرز بسته‌های TCP را تضمین نمی‌کند. `tlsrec` واقعاً framing رکورد TLS را تغییر می‌دهد.
تغییر ترتیب writeهای TCP معادل disorder بسته‌ها نیست و داده را خراب می‌کند؛ به همین دلیل چنین گزینه‌ای در relay پذیرفته نمی‌شود.
QUIC نیز با بریدن دلخواه دیتاگرام قابل fragment کردن نیست و این نسخه تغییری روی UDP انجام نمی‌دهد.

## دانلود نسخهٔ آزمایشی از GitHub

workflow **Go** روی push و PR تست‌های Linux/Windows را اجرا می‌کند و پس از موفقیت، بسته‌های قابل‌دانلود برای Linux و Windows (amd64/arm64) و Android (arm64) می‌سازد. در **Actions → Go → run → Artifacts** بستهٔ سیستم خود را دریافت کنید. هر بسته فایل اجرایی، config نمونه، اطلاعات commit/نسخه و checksum دارد؛ باینری backend داخل آن نیست.

**[راهنمای دانلود، بررسی checksum و تست قدم‌به‌قدم](docs/testing-builds.md)**

نسخهٔ Android فقط CLI است، نه APK یا برنامهٔ VPN. artifactها snapshot آزمایشی‌اند و ۱۴ روز نگهداری می‌شوند؛ بیلد به معنی تست موفق روی اینترنت ایران نیست.

## ساخت و اجرا

Go 1.21 یا بالاتر، فقط standard library؛ برای build نیازی به دانلود ماژول نیست. برای توسعه از نسخهٔ پشتیبانی‌شده و به‌روز Go استفاده کنید؛ CI از Go stable استفاده می‌کند.

```sh
go build -trimpath -o bin/zed ./cmd/zed
./bin/zed init > config.json
./bin/zed check -config config.json
./bin/zed capabilities
```

### استفاده در مرورگر و برنامه‌ها با SOCKS5

```sh
./bin/zed socks -listen 127.0.0.1:1080 -config config.json
```

پروکسی SOCKS5 برنامه را روی `127.0.0.1:1080` تنظیم کنید. برای curl:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

`socks5h` نام مقصد را به Zed می‌فرستد؛ در حالت مستقیم، Zed از resolver سیستم استفاده می‌کند.
این نسخه فقط **TCP CONNECT** را می‌پذیرد؛ UDP ASSOCIATE و BIND پشتیبانی نمی‌شوند.
QUIC، DNS مستقلِ برنامه و ترافیکی که از SOCKS عبور نکند تحت پوشش نیستند؛ این ابزار VPN یا kill-switch نیست.

### اتصال به xray / sing-box موجود

ابتدا backend خود را با یک ورودی SOCKS5 محلی راه‌اندازی کنید، سپس:

```sh
./bin/zed socks -listen 127.0.0.1:1080 -via 127.0.0.1:1081 -config config.json
```

در این حالت نام مقصد برای resolve به backend ارسال می‌شود. IP محلی backend، IP مقصد policy نیست؛
برای مقصدهای نام‌دار با IP نامعلوم، فیلترهای IP/CIDR تطبیق نمی‌یابند. خرابی backend باعث خطا می‌شود، **نه اتصال مستقیم خودکار**.
`-via` برای حالت `relay` هم قابل استفاده است. پروتکل‌های VLESS/Trojan/Reality را خود xray/sing-box پیاده‌سازی می‌کند؛ Zed config مربوط به node را تولید نمی‌کند. بدون فلگ‌های managed زیر، اجرای backend بر عهدهٔ شماست.

**مرز مهم:** تغییرات DPI این مرحله روی جریان داخلیِ برنامه اعمال می‌شوند، نه روی handshake بیرونیِ تونل رمزگذاری‌شدهٔ backend.
بنابراین `-via` به‌تنهایی به معنی fragment کردن TLS/Reality خود xray یا تضمین عبور تونل از DPI نیست.

### اجرای خودکار backend موجود (managed mode)

باینری backend را خودتان از منبع مورداعتماد نصب کنید؛ Zed هیچ فایل اجرایی دانلود نمی‌کند و فقط مسیر **مطلق** می‌پذیرد:

```sh
./bin/zed socks -listen 127.0.0.1:1080 \
  -backend xray -backend-bin /opt/xray/xray \
  -backend-config examples/xray-socks-direct.json \
  -via 127.0.0.1:1081
```

برای sing-box، از `-backend sing-box`، مسیر مطلق باینری آن و فایل `examples/sing-box-socks-direct.json` استفاده کنید.
**این دو نمونه فقط SOCKS → direct هستند و node پروکسی ندارند**؛ برای تست اتصال و مدیریت پردازش‌اند، نه پیکربندی آمادهٔ ضدسانسور.
نمونه‌ها در این محیط با باینری واقعی backend بررسی نشده‌اند؛ نسخهٔ نصب‌شده باید config را در مرحلهٔ check بپذیرد.

در managed mode، Zed:
- نسخه و config بومی را قبل از شروع سرویس بررسی می‌کند؛
- همان snapshot موقت JSON را برای check و run استفاده می‌کند؛
- پس از احراز آماده‌بودن SOCKS5، درخواست‌های frontend را می‌پذیرد؛
- با خروج backend، frontend و اتصال‌های فعال را متوقف می‌کند؛ بدون restart یا fallback مستقیم؛
- با Ctrl-C/SIGTERM، backend را متوقف و snapshot موقت را پاک می‌کند.

`-via` باید دقیقاً به ورودی SOCKS5 تعریف‌شده در config بومی اشاره کند؛ در managed mode فقط IP literalِ loopback و پورت آزاد مجاز است.
اگر ورودی backend احراز هویت دارد، `-via-auth` و متغیرهای محیطی بخش بعد را اضافه کنید.
فایل `-config` مربوط به موتور Zed است؛ `-backend-config` یک **JSON بومیِ جداگانه** برای backend است.
خروجی stdout/stderr backend عمداً چاپ نمی‌شود؛ در صورت خطای config، دستور check خود backend را در محیط خصوصی اجرا کنید.
جزئیات timeout، Windows، فایل‌های محرمانه و محدودیت‌های readiness: [docs/backend.md](docs/backend.md).

### احراز هویت

برای فعال‌سازی احراز هویت ورودی، متغیرهای محیطی `ZED_SOCKS_USER` و `ZED_SOCKS_PASSWORD` را با روش امن محیط خود تنظیم کنید و اجرا کنید:

```sh
./bin/zed socks -auth -listen 127.0.0.1:1080
```

برای backend دارای احراز هویت، `ZED_BACKEND_USER` و `ZED_BACKEND_PASSWORD` را تنظیم و `-via-auth` را همراه `-via` اضافه کنید.
رمزها فلگ CLI ندارند و در log چاپ نمی‌شوند، اما متغیرهای محیطی نیز برای پردازش‌های مجازِ سیستم محرمانه نیستند.
احراز هویت RFC 1929 رمزگذاری ندارد؛ فقط روی loopback یا مسیر مورداعتماد استفاده شود.
SOCKS روی آدرس غیرloopback فقط با **هر دو** گزینهٔ `-allow-remote` و `-auth` مجاز است؛ حتی در این حالت firewall و کنترل دسترسی لازم است.

### تست دستی relay

این relay **SOCKS/HTTP proxy نیست**؛ تمام اتصال‌هایش به یک upstream ثابت می‌روند.

```sh
./bin/zed relay -listen 127.0.0.1:8443 -upstream example.com:443 -config config.json
```

در ترمینال دوم، با حفظ نام دامنه و اعتبارسنجی گواهی TLS:

```sh
curl --http1.1 --connect-to example.com:443:127.0.0.1:8443 https://example.com/
```

این دستور به اینترنت نیاز دارد؛ تست‌های خود پروژه کاملاً محلی‌اند. پورت‌ها در policy، پورت **upstream** هستند، نه پورت listen.
پیش‌فرض listen روی loopback است؛ روی شبکهٔ عمومی بدون کنترل دسترسی منتشرش نکنید. برای Android هنوز اپ، JNI یا VPN service ارائه نشده است.

برای بررسی یک فایل باینری حاوی first-flight خام TLS/HTTP:

```sh
./bin/zed inspect -input request.bin
```

خروجی `inspect` نام میزبان را نشان می‌دهد؛ داده‌های حساس کاربران را ثبت یا منتشر نکنید.

## توسعه و تست

```sh
go test -race -cover ./...
go vet ./...
go test ./core/engine -run='^$' -fuzz=FuzzInspect -fuzztime=10s -parallel=2
go test ./core/packet -run='^$' -fuzz=FuzzPacket -fuzztime=10s -parallel=2
go test ./core/socks5 -run='^$' -fuzz=FuzzRequest -fuzztime=10s -parallel=2
go test ./core/engine -run='^$' -bench=. -benchmem
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build ./...
```

Cross-build موفق به معنی پشتیبانی از interception یا VPN روی آن سیستم‌عامل نیست.

## ساختار

```text
cmd/zed/       CLI: init, check, capabilities, inspect, relay, socks
core/          مدل config، validation، policy، strategy subset
core/engine/   پارسرهای محدودشده و تبدیل TLS/HTTP؛ بدون دسترسی شبکه
core/packet/   سازندهٔ بستهٔ TCP، split، decoy و checksum؛ بدون ارسال
core/relay/    اجرای موتور stream با TCP، مقصد ثابت یا ورودی SOCKS5
core/socks5/   پروتکل CONNECT، احراز هویت، readiness probe و dialer به backend
core/backend/ نسخه/check/run، snapshot config، نظارت بر خروج و توقف پردازش
core/platform/ قرارداد آداپتورهای privileged؛ فعلاً ErrUnavailable
```

جزئیات رفتار، محدودیت‌ها، نقشهٔ راه و منابع: [docs/architecture.md](docs/architecture.md).
