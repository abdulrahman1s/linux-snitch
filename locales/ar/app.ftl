search = بحث
connections = الاتصالات
sent = مُرسَل
received = مُستقبَل
today = اليوم
yesterday = أمس
summary = الملخّص
statistics = الإحصاءات
server = الخادم
program = البرنامج
rules = القواعد
cancel = إلغاء
list-comma = ،{" "}

page-map = الخريطة
page-log = سجل الاتصالات
page-rules = القواعد
page-lists = قوائم الحظر
page-profiles = الأوضاع الشخصية
page-settings = الإعدادات
toggle-inspector = إظهار لوحة التفاصيل أو إخفاؤها
mode = الاتصالات التي لا قاعدة لها
profile = الوضع الشخصي
no-profile = بلا وضع شخصي
mode-is = النمط: { $mode }
mode-and-profile = النمط: { $mode }. الوضع الشخصي: { $profile }

filter-incoming = الاتصالات الواردة فقط
filter-denied = الاتصالات المحظورة فقط
filter-time = وقت آخر اتصال
since-always = كل الاتصالات
since-now = من الآن فصاعدًا
since-hour = آخر ساعة
since-today = اليوم
since-week = آخر 7 أيام
scope-names = الاسم
scope-program = البرنامج
scope-server = الخادم
scope-address = العنوان
scope-service = المنفذ
scope-country = البلد
scope-city = المدينة
search-clear = مسح البحث
search-hints = اقتراحات للبحث
token-scope = ما الذي يُقارَن به
token-remove = إزالة
only-unconfirmed = بانتظار قرارك
only-places = مكان على الخريطة
nothing-fits = لا توجد اتصالات تطابق البحث.
no-connections = لا توجد اتصالات بعد. ستظهر هنا فور أن يُجري أحد البرامج اتصالًا.

open-group = فتح
close-group = إغلاق
incoming-only = اتصالات واردة
via = شُغِّل من { $app }
switch-allow = السماح لـ { $name }
switch-deny = حظر { $name }
switch-remove = إزالة هذه القاعدة
traffic-now = مُرسَل { $up }، مُستقبَل { $down }
sort = الترتيب
sort-activity = آخر نشاط
sort-name = الاسم
sort-total = حجم البيانات
sort-sent = المُرسَل
sort-received = المُستقبَل
group = التجميع حسب
group-app = البرنامج
group-domain = النطاق
group-country = البلد
group-no-country = الشبكة المحلية وغير المعروف
switch-not-here = لا توجد قواعد للبلدان. افتحه لاختيار نطاق.
menu-rule = قاعدة جديدة…
menu-show-rules = عرض القواعد
menu-copy = نسخ
menu-forget = إزالة من القائمة…
forget-title = { $count ->
    [one] إزالة اتصال واحد؟
    [two] إزالة اتصالين؟
    [few] إزالة { $count } اتصالات؟
   *[other] إزالة { $count } اتصالًا؟
}
forget-text = سيُحذف سجلّها وحجم بياناتها. تبقى القواعد كما هي، ويظهر الاتصال من جديد عند استخدامه.
forget-do = إزالة

log-all = عرض كل الاتصالات
log-counts = { $connections } إلى { $domains }
count-connections = { $count ->
    [zero] لا اتصالات
    [one] اتصال واحد
    [two] اتصالان
    [few] { $count } اتصالات
   *[other] { $count } اتصالًا
}
log-newer = { $count ->
    [one] سطر جديد
    [two] سطران جديدان
    [few] { $count } أسطر جديدة
   *[other] { $count } سطرًا جديدًا
}
log-empty = لا شيء بعد. سيظهر هنا سطر لكل اتصال جديد. لا يُحفظ السجل، بل يبدأ من جديد مع بدء الخدمة.
log-allowed = مسموح: من { $app } إلى { $server } في { $time }
log-denied = محظور: من { $app } إلى { $server } في { $time }
log-incoming-allowed = مسموح: من { $server } إلى { $app } في { $time }
log-incoming-denied = محظور: من { $server } إلى { $app } في { $time }

chart-label = حركة البيانات عبر الوقت: مُرسَل { $up }، مُستقبَل { $down }
chart-bar =
    { $time }
    مُرسَل { $up }، مُستقبَل { $down }
zoom-in = مدّة أقصر
zoom-out = مدّة أطول
earlier = الأقدم
later = الأحدث
now = الآن
last-seconds = { $count ->
    [few] آخر { $count } ثوانٍ
   *[other] آخر { $count } ثانية
}
last-minutes = { $count ->
    [few] آخر { $count } دقائق
   *[other] آخر { $count } دقيقة
}
last-hours = { $count ->
    [few] آخر { $count } ساعات
   *[other] آخر { $count } ساعة
}
last-days = { $count ->
    [few] آخر { $count } أيام
   *[other] آخر { $count } يومًا
}

summary-counts = { $programs }، { $domains }
count-programs = { $count ->
    [zero] لا برامج
    [one] برنامج واحد
    [two] برنامجان
    [few] { $count } برامج
   *[other] { $count } برنامجًا
}
count-domains = { $count ->
    [zero] لا نطاقات
    [one] نطاق واحد
    [two] نطاقان
    [few] { $count } نطاقات
   *[other] { $count } نطاقًا
}
count-servers = { $count ->
    [zero] لا خوادم
    [one] خادم واحد
    [two] خادمان
    [few] { $count } خوادم
   *[other] { $count } خادمًا
}
count-chosen = المحدَّد: { $count }
count-denied = { $count } محظور
count-unconfirmed = { $count } بانتظار قرارك
count-incoming = { $count } وارد
count-times = { $count ->
    [one] مرة واحدة
    [two] مرتان
    [few] { $count } مرات
   *[other] { $count } مرة
}
times-and-last = { $times }، { $last }
top-programs = أكثر البرامج
top-domains = أكثر النطاقات
top-countries = أكثر الدول
down-and-up = تنزيل { $down }، رفع { $up }
amount-or-rate = التبديل بين الحجم والسرعة
back-to-summary = العودة إلى الملخّص
fact-last = آخر نشاط
fact-first = أول ظهور
fact-allowed = مسموح
fact-denied = محظور
fact-names = الأسماء
fact-addresses = العناوين
fact-services = المنافذ
fact-places = الأماكن
fact-file = الملف
fact-via = شُغِّل من
fact-user = المستخدم
fact-process = العملية
fact-id = المعرّف
and-more = و{ $count } غيرها
first-and-more = { $first } و{ $count } غيرها
any-server = أي خادم
no-server = لا خادم
local-network = الشبكة المحلية
many-at-once = البث العام والبث المتعدد
server-port = { $server }، المنفذ { $port }
no-rules = لا توجد قاعدة لهذا، لذلك يقرّر النمط: { $mode }.
all-rules = عرض كل القواعد
rule-every-app = { $server }، لكل البرامج
rules-of-list = { $name } (قائمة حظر)
rules-of-group = { $name } (مجموعة قواعد)

offline-missing = الخدمة لا تعمل
offline-missing-text = يعرض Linux Snitch ما تراه الخدمة snitchd. شغّلها بالأمر “systemctl start linux-snitch”، وستتصل هذه النافذة تلقائيًا.
offline-forbidden = لا توجد صلاحية
offline-forbidden-text = لا يستطيع رؤية الاتصالات وتغييرها إلا أعضاء المجموعة linux-snitch. إن ثبّتّه للتو فأعد تشغيل الحاسوب. وإلا فأضف مستخدمك إلى المجموعة أولًا.
offline-version = الخدمة من إصدار آخر
offline-version-text = جرى تحديث Linux Snitch، لكن الخدمة ما زالت تعمل بالإصدار السابق. أعد تشغيلها بالأمر “systemctl restart linux-snitch”.

locked = الخوادم التي جرى الاتصال بها خاصة بك
locked-about = أدخل كلمة المرور لرؤيتها. يمنع هذا البرامج الأخرى من قراءة ما تستخدم الإنترنت من أجله. أما الأسئلة عن الاتصالات الجديدة فتظهر من دونها.
locked-show = عرض الاتصالات

option-unknown = خيار غير معروف { $option } (انظر ‎--help)
option-value = الخيار { $option } يحتاج إلى قيمة
option-size = يُكتب الحجم هكذا: 1180x680
option-group = ينبغي أن تكون قيمة ‎--group‎ إحدى: app أو domain أو country
option-page = الصفحات هي { $pages }
usage =
    يعرض البرامج التي تتصل بالإنترنت، ويسألك قبل أن تتصل

    الاستخدام: linux-snitch [options]

    --app NAME         فتح النافذة على هذا التطبيق
    --page PAGE        map أو log أو rules أو lists أو profiles أو settings
    --search WORDS     البحث عن هذه الكلمات، وبينها فواصل
    --group BY         ما يظهر في أعلى القائمة: app أو domain أو country
    --background       بلا نافذة، التنبيهات فقط
    --dark, --light    بدلًا من مظهر سطح المكتب
    --demo             اتصالات مُختلقة، من دون الخدمة
    --transparent      مع --demo: رؤية سطح المكتب خلف النافذة
    --screenshot FILE  حفظ صورة للعرض التجريبي بصيغة PNG ثم الإنهاء
    --size WxH         حجم النافذة
    --version          عرض الإصدار

# من أين جاء البرنامج
origin = المصدر
origin-searching = جارٍ سؤال مدير الحزم…
origin-nobody = لا ينتمي الملف إلى أي حزمة مثبّتة. هذا طبيعي للبرامج التي نزّلتها أو بنيتها بنفسك.
origin-nix = حزمة Nix
origin-debian = حزمة Debian
origin-rpm = حزمة RPM
origin-arch = حزمة Arch
origin-flatpak = Flatpak
origin-snap = Snap
origin-steam = Steam
origin-appimage = AppImage
origin-built-here = بُني على هذا الحاسوب
origin-same = لم يتغيّر منذ تثبيته
origin-changed = تغيّر الملف بعد تثبيته
fact-source = النوع
fact-package = الحزمة
fact-from = الجهة
fact-signed = وقّعه
