<div align="right" dir="rtl">

# TorSwitch v2.2.2

[English](README.md) · **العربية** · [Français](README.fr.md)

</div>

[![tests](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml/badge.svg)](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Kali / Debian](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-orange.svg)](https://www.kali.org/)

> **الحالة: تجريبي (experimental).** لم يتم بعد اختبار TorSwitch اختباراً تكاملياً على نظام Kali / Debian حقيقي مع اتصال Tor حي. اقرأ قسم [الاختبارات والتحقق](#الاختبارات-والتحقق) وقسم [القيود والمخاطر المعروفة](#القيود-والمخاطر-المعروفة) قبل الاعتماد عليه.
>
> **الصور في هذا الملف موسومة بـ Demo عندما تكون حالة النظام محاكاة.** تستخدم العروض التوضيحية قيماً اصطناعية وأوامر نظام وهمية (Mock)؛ ولا تُظهر اتصال Tor حياً.

## ما هو TorSwitch؟

TorSwitch أداة سطر أوامر مكتوبة بلغة Python لأنظمة Kali Linux وDebian. تقوم بتوجيه اتصالات TCP واستعلامات DNS في النظام عبر Tor باستخدام `iptables`، وحظر المرور الذي لا تعرف الأداة كيفية توجيهه بأمان، ومراقبة قواعدها عبر Watchdog يعمل بمنطق الإغلاق عند الفشل (fail-closed)، ثم استعادة إعدادات الشبكة السابقة بأمر واحد.

الأداة موجهة لآلات الاختبار والمختبرات التي يكون فيها استخدام بوابة Tor شفافة مفيداً، مع إبقاء مسار الاستعادة واضحاً وقابلاً للمراجعة.

## المشكلة التي تحاول حلها

يتطلب تشغيل وسيط Tor الشفاف يدوياً عدة خطوات مترابطة: نسخ قواعد الجدار الناري احتياطياً، وضبط `TransPort` و`DNSPort` في Tor، وحظر IPv6 وحركة المرور غير TCP، وتغيير DNS بطريقة آمنة، والتحقق من أن عنوان IP الخارجي هو فعلاً عنوان خروج Tor، ثم التراجع عن كل شيء عند فشل أمر أو تغيير خدمة أخرى للقواعد. أي إعداد جزئي قد يرسل حركة المرور بصمت خارج Tor.

يجمع TorSwitch هذه الخطوات في أوامر قليلة ويعمل بمنطق **الإغلاق عند الفشل (fail-closed)**: تُثبَّت قواعد الجدار الناري ويُتحقق منها قبل تشغيل Tor، وإذا تغيّرت القواعد لاحقاً يقفل Watchdog الشبكة بدلاً من تركها مكشوفة. وعند فشل `on` يتراجع عن الإعداد ويخبر المستخدم بوضوح أن الجهاز **غير محمي**.

## الميزات الموجودة فعلاً في v2.2.2

- إعادة توجيه اتصالات TCP واستعلامات DNS في النظام إلى Tor عبر `iptables`.
- رفض الحركة الأخرى (UDP وICMP وIPv6 والحركة المُمرَّرة). تبقى حركة الشبكة المحلية (LAN) مباشرة باستثناء DNS.
- التحقق من القواعد المحمّلة في الجدار الناري ومقارنتها بالقواعد المخططة قبل حفظها.
- مراقبة القواعد كل ثانيتين؛ وعند تغيّرها يُفعَّل قفل طارئ للشبكة.
- استعادة DNS وإعداد Tor وقواعد الجدار الناري عبر `off` أو `recover`.
- دعم اختيار بلد الخروج (`on --country de`) ووصلات obfs4 (`on --bridges FILE`).
- تشغيل أمر واحد داخل مساحة أسماء شبكة معزولة (network namespace) يكون منفذها الوحيد هو Tor SOCKS (`-p COMMAND`).
- توفير لوحة متابعة حية (`status`)، وأوامر `newnym` و`rotate -i` و`leaktest` و`doctor` و`boot enable` / `boot disable`.
- التثبيت من المصدر عبر `sudo python3 torswitch.py install`، أو من حزمة Debian المبنية بواسطة `build_deb.sh`.
- تضمين 43 اختبار وحدة (unit test) بأوامر نظام وهمية، مع سير عمل GitHub Actions لفحص صياغة Python وتشغيل الاختبارات والتحقق من الحزمة.

## طريقة العمل (المعمارية)

1. **الفحص المسبق والنسخ الاحتياطي.** يتحقق من صلاحيات root وsystemd و`tor` و`iptables` و`ip6tables` ومستخدم Tor. يحفظ قواعد الجدار الناري (عند توفر الأدوات) ونسخ الإعدادات في `/var/lib/torswitch/` بصلاحيات خاصة.
2. **إعداد Tor.** يضيف كتلة مُدارة بين `## TORSWITCH BEGIN` و`## TORSWITCH END` في `/etc/tor/torrc` (`TransPort 9040` و`DNSPort 5353` و`ControlPort 9051`). تُعطَّل الإعدادات المتعارضة بعلامة خاصة وتُستعاد عند تنفيذ `off`.
3. **الجدار الناري.** قبل إعادة تشغيل Tor تُنشأ سلاسل `TORSWITCH_*` الخاصة بالأداة فقط: NAT يعيد توجيه TCP وDNS إلى Tor، وfilter يرفض كل شيء آخر، والحركة المُمرَّرة تُرفض باستثناء LAN-to-LAN، ويُرفض IPv6. يتم التحقق من القواعد المحمّلة عبر النواة.
4. **DNS.** يكتب `/etc/resolv.conf` بالقيمة `nameserver 127.0.0.1` بعد نسخ الملف أو الرابط السابق احتياطياً.
5. **التحقق.** يشغّل Tor، وينتظر اكتمال bootstrap بنسبة 100%، وينتظر دوائر صالحة، ثم يتحقق عبر `check.torproject.org` من أن عنوان IP الخارجي هو عنوان Tor. أي فشل يؤدي إلى التراجع.
6. **Watchdog.** خدمة systemd تفحص بصمة الجدار الناري وDNS وTor كل ثانيتين. عند تغيّر القواعد تُعيد DNS عند الحاجة، وتعيد تشغيل Tor إذا توقف، وتقفل الشبكة عندما لا تبقى القواعد سليمة.

مع `boot enable` تقفل وحدة الإقلاع المبكر الشبكة أولاً، ثم تثبّت القواعد وتتحقق منها، وبعد ذلك فقط تزيل القفل. وتتولى وحدة اتصال الإقلاع تشغيل Tor وبدء Watchdog.

### الأدوات المعزولة (`-p`)

```bash
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

ينشئ `torswitch -p` مساحة أسماء شبكة جديدة لا تحتوي إلا على واجهة loopback. يعمل الأمر بمستخدمك الذي استدعى sudo (بصلاحيات غير مميزة، فلا يستطيع العودة إلى الشبكة الحقيقية). يرسل `proxychains4` اتصالات TCP عبر مرحّل محلي إلى منفذ SOCKS في Tor، مع بيانات اعتماد جديدة لكل تشغيل لعزل الدوائر. لا تجد المقابس الخام (raw sockets) وUDP أي طريق للخروج، فتفشل بأمان.

يعمل TCP فقط: فحوص SYN والمسح عبر UDP لا تعمل. البرامج التي تتجاهل `proxychains` — ومنها كثير من أدوات Go — لا تحصل على شبكة إلا إذا ضُبطت لاستخدام `socks5://127.0.0.1:9050` عبر مرحّل مساحة الأسماء. تتطلب الميزة `util-linux` (`unshare`) و`proxychains4`.

## المتطلبات والتوافق

- **نظام التشغيل:** Kali Linux أو Debian مع **systemd**.
- **Python:** الإصدار 3.9 أو أحدث. يعتمد السكربت على وحدات POSIX فقط (`fcntl` و`pwd` و`termios` و`tty`) وليس تطبيقاً لنظامي Windows أو macOS.
- **الأدوات المطلوبة:** `tor` و`iptables` (مع `ip6tables`) و`iproute2` و`systemd` و`util-linux`.
- **أدوات اختيارية:** `proxychains4` للميزة `-p`، و`obfs4proxy` لـ `--bridges`.
- معظم الحزم المطلوبة موجودة عادةً في Kali/Debian. يحاول `on`/`install` تثبيت حزم `tor` و`iptables` الناقصة عبر `apt-get`، لكن بقية التبعيات يجب أن تكون متاحة.
- **غير مُختبر في v2.2.2:** Tor الحي، أو عتاد/آلة Kali أو Debian حقيقية، أو إقلاع وإعادة تشغيل systemd، أو تثبيت `.deb`، أو Docker، أو VPN. كما لا يتم فحص جداول nftables الأصلية.

## التثبيت

### من المصدر

```bash
git clone https://github.com/Ox-abdellah/torswitch.git
cd torswitch
sudo python3 torswitch.py install
```

يتحقق `install` من التبعيات ويثبّت الأمر في `/usr/local/bin/torswitch` مع رابط رمزي في `/usr/sbin/torswitch` حتى يعمل `sudo torswitch` مع إعدادات `PATH` الآمنة.

**الترقية من v2.0:** نفّذ `sudo torswitch off` بالنسخة القديمة أولاً. النسخة القديمة الموجودة في `/usr/local/bin` لها أولوية على حزمة `.deb`.

### حزمة Debian

ابنِ الحزمة من المصدر الحالي:

```bash
sh build_deb.sh
sudo apt install ./torswitch_2.2.2_all.deb
```

أو نزّل ملف الإصدار من [GitHub Releases](https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2):

```text
https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb
```

بيانات الحزمة في هذا الإصدار: `Package: torswitch` و`Version: 2.2.2` و`Architecture: all`. التبعيات هي `python3, tor, iptables, iproute2, systemd, util-linux`، والحزم الموصى بها هي `obfs4proxy, proxychains4`. محتوى الحزمة هو `/usr/bin/torswitch`؛ ويقوم سكربت `prerm` عند الإزالة بتعطيل حماية الإقلاع، وتنفيذ `torswitch recover`، وحذف وحدات systemd الخاصة بـ TorSwitch، وإعادة تحميل systemd.

ملف `.deb` مرفق فقط في GitHub Release ولا يُتتبَّع داخل Git.

> **ملاحظة عن المستودع:** الملف `torswitch_v2.py` هو سكربت v2.0 القديم المحفوظ لأغراض التاريخ. لا يتم تثبيته أو اختباره في v2.2.2. استخدم `torswitch.py` في جميع عمليات التثبيت الحالية.

## الاستخدام

نفّذ الأوامر باستخدام `sudo`:

| الأمر | الوصف |
|---|---|
| `sudo torswitch on` | تفعيل توجيه Tor |
| `sudo torswitch on --country de` | اختيار بلد الخروج (يقلل إخفاء الهوية) |
| `sudo torswitch on --bridges bridges.txt` | استخدام وصلات obfs4، سطر لكل وصلة |
| `sudo torswitch off` | استعادة الشبكة العادية |
| `sudo torswitch` / `status` | فتح لوحة المتابعة الحية |
| `sudo torswitch newnym` | طلب دوائر جديدة (قد لا يتغير عنوان IP الخارجي) |
| `sudo torswitch rotate -i 60` | طلب دوائر جديدة كل N ثانية (الحد الأدنى 10) |
| `sudo torswitch -p COMMAND` | تشغيل أداة واحدة معزولة خلف Tor |
| `sudo torswitch leaktest` | رمز الخروج 0 = نجاح، 1 = فشل، 2 = نتيجة غير حاسمة |
| `sudo torswitch boot enable` / `disable` | تفعيل أو تعطيل الحماية من بدء تشغيل النظام |
| `sudo torswitch doctor` | فحص صحة النظام وطباعة تلميحات الإصلاح |
| `sudo torswitch recover` | استعادة طارئة |
| `sudo torswitch help` | عرض المساعدة الكاملة المدمجة |

أمثلة:

```bash
# التفعيل وعرض الحالة
sudo torswitch on
sudo torswitch status

# استعادة الشبكة العادية
sudo torswitch off

# استعادة طارئة إذا توقف الإنترنت
sudo torswitch recover

# فحص حالة الحماية
sudo torswitch leaktest
sudo torswitch doctor

# طلب دائرة جديدة، أو التبديل كل 60 ثانية حتى Ctrl+C
sudo torswitch newnym
sudo torswitch rotate -i 60

# تشغيل أداة TCP واحدة داخل مساحة الأسماء المعزولة
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

### مفاتيح لوحة المتابعة

داخل لوحة `status` التفاعلية: `1` لتغيير الهوية، و`2` للمساعدة، و`3` للاستعادة (اضغط مرتين للتأكيد)، و`4` لتفعيل/إيقاف التبديل التلقائي كل N ثانية، و`0` أو `q` للخروج مع إبقاء Tor يعمل.

### ملفات الوصلات (Bridges)

يتوقع `--bridges` وصلة obfs4 واحدة في كل سطر، مع أو بدون البادئة `Bridge`. يتم التحقق من الصيغة ورفض الأسطر غير الصالحة. استخدم فقط وصلات تملك إذناً باستخدامها:

```text
obfs4 <IP>:<PORT> <40-CHAR-FINGERPRINT> cert=<BASE64-CERT> iat-mode=0
```

### رموز خروج `leaktest`

- `0`: نجحت جميع الفحوص المذكورة.
- `1`: فشل فحص واحد على الأقل، أو كان TorSwitch متوقفاً.
- `2`: لم يُرصد فشل، لكن فحصاً واحداً على الأقل كانت نتيجته غير حاسمة.

## الحالات والتحذيرات

| الحالة | المعنى |
|---|---|
| `OFF` | لا توجد قواعد TorSwitch |
| `CONNECTING` | القواعد نشطة، لكن Tor غير جاهز |
| `PROTECTED` | جميع فحوص البرنامج ناجحة |
| `UNMONITORED` | قواعد الحماية موجودة، لكن Watchdog لا يعمل |
| `DEGRADED` | القواعد أو DNS ليست كما هو متوقع |
| `BLOCKED` / `PARTIAL` | القفل الطارئ مكتمل / غير مكتمل |

تحذيرات مهمة:

- **فشل `on` يعني أنك غير محمي.** إذا فشل `on` يتراجع TorSwitch عن الإعداد لاستعادة الشبكة العادية ويطبع `YOU ARE NOT PROTECTED` أو `Rollback INCOMPLETE`. نفّذ `sudo torswitch recover` إذا كان التراجع غير مكتمل.
- **الحالتان `DEGRADED` أو `PARTIAL` تتطلبان انتباهاً.** استخدم `sudo torswitch doctor` و`sudo torswitch status` و`sudo torswitch recover` وفق ما يوجّهه المخرج.
- **يُقطع جلسة SSH الحالية أثناء تشغيل Tor** بسبب Kill Switch. لا تفعّل TorSwitch على خادم بعيد بدون وصول محلي أو وصول خارجي بديل.
- **لا تفعّل `boot` مع Docker إذا لم تكن قادراً على الاستعادة محلياً.** من المرجح أن يقفل الإقلاع المحمي الشبكة عندما يغيّر Docker قواعد الجدار الناري.
- **`--country` يقلل إخفاء الهوية** بتقليص مجموعة عقد الخروج المتاحة. يطبع TorSwitch تحذيراً عند استخدامه.
- **قد لا يغيّر `newnym` و`rotate` عنوان IP الخارجي.** الدائرة الجديدة لا تضمن عقدة خروج جديدة.
- **`leaktest` محدود بالفحوص التي يعرضها.** نجاحه لا يثبت عدم وجود تسريب في أصناف حركة أو تطبيقات أخرى.

## الاختبارات والتحقق

شغّل مجموعة اختبارات الوحدة محلياً:

```bash
python3 -m unittest discover -s tests -v
```

حالة الأمان المعلنة للمشروع في v2.2.2 هي:

| الفحص | النتيجة | البيئة |
|---|---|---|
| اختبارات الوحدة | 43 / 43 ناجحة | أوامر نظام وهمية (Mocked) |
| UDP المباشر، وDNS الموجّه إلى الراوتر، وTCP | لم تُرسل مباشرة؛ تمت إعادة توجيه DNS | iptables حقيقي، مساحة أسماء معزولة، بدون Tor |
| إفشال كل أمر من أوامر `boot-lock` بالتناوب (214 تشغيلاً) | 0 حزمة فحص مسرّبة | نفس البيئة؛ فحص UDP |
| عزل `-p`: المقابس المباشرة والخام ومقابس الحزم | جميعها محظورة | مساحة أسماء حقيقية؛ Tor وproxychains محاكيان |

**لم يُختبر:** Tor الحي، أو عتاد/آلة Kali أو Debian حقيقية، أو إقلاع وإعادة تشغيل systemd، أو تثبيت `.deb`، أو Docker، أو VPN. **ولا يوجد تدقيق أمني مستقل.**

يعمل سير عمل GitHub Actions عند الدفع وطلبات السحب. يتحقق من صياغة Python، ويشغّل اختبارات الوحدة على Python 3.9 و3.12، ويبني حزمة Debian عبر `build_deb.sh`، ويتحقق من بياناتها ومحتواها وسكربت `prerm`، ثم يرفع الحزمة كـ artifact. راجع [تبويب Actions](https://github.com/Ox-abdellah/torswitch/actions) لنتائج التشغيل الفعلية.

> **الاختبارات الآلية ليست تدقيقاً أمنياً مستقلاً ولا اختباراً كاملاً على نظام حقيقي مع اتصال Tor حي.** تستبدل اختبارات الوحدة أوامر النظام بأوامر وهمية. أما فحوص الجدار الناري ومساحة الأسماء المعزولة المذكورة أعلاه فقد نُفِّذت منفصلة وبدون Tor. تعامل مع الحالة التجريبية بجدية.

## القيود والمخاطر المعروفة

- حركة الشبكة المحلية (LAN) باستثناء DNS تخرج مباشرة خارج Tor.
- بدون `-p`، تستخدم أدوات مقابس الحزم (`masscan` و`zmap` و`nmap --send-eth`) **عنوان IP الحقيقي**.
- يمكن لمستخدم root والعمليات التي تعمل بمستخدم Tor تجاوز الحماية.
- يتفاعل Watchdog مع التغييرات خلال ثوانٍ؛ لكنه لا يمنعها. كما لا يفحص جداول nftables الأصلية.
- قد تشترك التطبيقات في دوائر Tor نفسها، لذا يمكن ربط نشاطها ببعضه.
- تُطبَّق القواعد واحدة تلو الأخرى وليس بشكل ذري (atomic).
- مع Docker، من المرجح أن يقفل الإقلاع المحمي الشبكة.
- إذا فشل `on` تُستعاد الشبكة العادية: وعندها **لست محمياً**.
- إخفاء عنوان IP لا يخفي هويتك: تسجيل الدخول وبصمة المتصفح وتوقيعات الأدوات ما زالت تكشفك. استخدم Tor Browser للتصفح الحساس.
- يعزل `-p` وصول الأمر إلى الشبكة، وليس بقية النظام. TCP فقط؛ كثير من أدوات Go تتجاهل proxychains؛ والحركة الخام وUDP تفشل بأمان.
- TorSwitch ليس بديلاً عن نظام تشغيل مُحصَّن أو مراجعة أمنية مستقلة أو ممارسات أمان تشغيلي. ولا يقدم ضماناً أو نسبة مئوية للأمان.

## إزالة البرنامج واستعادة الشبكة

أولاً استعد الشبكة وعطّل حماية الإقلاع:

```bash
sudo torswitch off
sudo torswitch recover        # استخدمه إذا كان off غير مكتمل أو توقف الإنترنت
sudo torswitch boot disable   # أوقف عودة الحماية عند الإقلاع التالي
```

في حزمة Debian تؤدي إزالة الحزمة إلى تشغيل سكربت `prerm`، الذي يعطّل وحدات الإقلاع، وينفّذ `recover`، ويحذف وحدات systemd الخاصة بـ TorSwitch، ويعيد تحميل systemd:

```bash
sudo apt remove torswitch
```

في التثبيت من المصدر احذف الأمر والوحدات المثبتة بعد الاستعادة:

```bash
sudo rm -f /usr/local/bin/torswitch /usr/sbin/torswitch
sudo rm -f /etc/systemd/system/torswitch-watchdog.service \
  /etc/systemd/system/torswitch-lock.service \
  /etc/systemd/system/torswitch-boot.service
sudo systemctl daemon-reload
```

تنظيف اختياري للحالة المحلية (فقط بعد استعادة الشبكة وعدم حاجتك إلى النسخ الاحتياطية أو ملف الوصلات):

```bash
sudo rm -rf /var/lib/torswitch /run/torswitch.lock
```

إذا كانت الاستعادة غير مكتملة فأعد تشغيل الجهاز؛ وإذا كانت حماية الإقلاع مفعّلة فنفّذ `sudo torswitch boot disable` عند الحاجة. يعيد `recover` إعدادات الجدار الناري وDNS وTor المحفوظة ويوقف Tor؛ وإذا لم يتوفر نسخ احتياطي لـ DNS يطلب من NetworkManager إعادة كتابة `/etc/resolv.conf`، وكحل أخير يكتب خوادم DNS عامة مؤقتة مع تحذير.

## معلومات الإصدار والترخيص

- **الإصدار:** `2.2.2` (`VERSION = "2.2.2"` في `torswitch.py`).
- **وسم الإصدار:** `v2.2.2`.
- **حزمة Debian:** `torswitch_2.2.2_all.deb` (مرفق في GitHub Release فقط).
- **الترخيص:** رخصة MIT، حقوق النشر (c) 2026 Ox-abdellah. راجع [LICENSE](LICENSE)؛ ملف الترخيص محفوظ دون تغيير.

## الإصدارات والصور

- **جميع الإصدارات:** <https://github.com/Ox-abdellah/torswitch/releases>
- **إصدار v2.2.2:** <https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2>
- **ملف حزمة Debian:** <https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb>
- **أرشيفات المصدر التلقائية من GitHub:** `Source code (zip)` و`Source code (tar.gz)` في صفحة الإصدار (مثال: <https://github.com/Ox-abdellah/torswitch/archive/refs/tags/v2.2.2.zip>).

### لقطات الشاشة

تستخدم لقطتا لوحة المتابعة وdoctor **بيانات Demo اصطناعية وأوامر نظام وهمية**؛ ولا تُظهران اتصال Tor حياً ولا تغييراً في شبكة المضيف. وتعرض لقطتا المساعدة مخرج CLI حقيقياً. أما لقطة الاختبارات فهي تشغيل محلي حقيقي على Windows مع طبقة توافق POSIX: أوامر النظام وهمية، واختبار واحد خاص بصلاحيات POSIX تم تخطيه على Windows؛ بينما يشغّل Linux CI الاختبارات الـ43 كاملة.

#### تخطيط لوحة المتابعة الحية — بيانات Demo

![لوحة متابعة TorSwitch في وضع Demo](docs/screenshots/01-dashboard-demo.png)

#### `torswitch help` — الأوامر

![جدول أوامر مساعدة TorSwitch](docs/screenshots/02-help-commands.png)

#### `torswitch doctor` — فحوص Demo

![أداة TorSwitch doctor في وضع Demo](docs/screenshots/03-doctor-demo.png)

#### تشغيل اختبارات الوحدة — تشغيل محلي بأوامر وهمية

![تشغيل محلي لاختبارات وحدة TorSwitch](docs/screenshots/04-tests.png)

#### `torswitch help` — مقتطف السلامة والملاحظات

![مقتطف السلامة والملاحظات من مساعدة TorSwitch](docs/screenshots/05-help-safety.png)

## الاستخدام القانوني والمسؤول

افحص فقط الأنظمة المصرح لك باختبارها. TorSwitch مخصص لأنظمة المختبر والاختبار على Kali/Debian. أنت مسؤول عن الالتزام بالقوانين والسياسات المطبقة على شبكتك وأهدافك. رخصة MIT — راجع [LICENSE](LICENSE).
