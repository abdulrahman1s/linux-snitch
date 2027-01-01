# نظام DNS المشفّر: في النافذة وفي snitchctl
page-dns = { "\u200F" }DNS المشفّر
factory-dns = يبحث عن أسماء الخوادم لكل التطبيقات باتصال مشفّر
backup-dns = إعدادات DNS المشفّر

problem-dns-stopped = خدمة DNS المشفّر متوقفة. إلى أن تعود، يجري البحث عن الأسماء كالسابق دون تشفير.
problem-dns-unreachable = لا يجيب أي خادم DNS مشفّر، لذا لا يُعثر على الأسماء. إن كانت لهذه الشبكة صفحة تسجيل دخول، فأوقف DNS المشفّر مؤقتًا لفتحها.
problem-dns-bypassed = غيّر برنامج آخر إعدادات DNS في هذا الجهاز، لذا يجري البحث عن الأسماء دون تشفير.
problem-dns-paused = أُوقف DNS المشفّر مؤقتًا. يجري البحث عن الأسماء في هذه الشبكة دون تشفير.

dns-health-unknown = لم يُستخدم بعد
dns-health-idle = خامل
dns-health-active = نشط
dns-health-down = لا يجيب

dns-manager-resolved = سيسأل systemd-resolved برنامج Linux Snitch بدل خوادم شبكتك. لن يتغيّر أي ملف في ‎/etc.
dns-manager-resolvconf = سيكتب resolvconf برنامج Linux Snitch خادمًا وحيدًا في ‎/etc/resolv.conf.
dns-manager-file = سيشير ‎/etc/resolv.conf إلى Linux Snitch، ويُحفظ الملف الحالي بجانبه.

dns-filters-nothing = لا يحجب شيئًا
dns-filters-malware = يحجب المواقع الضارة
dns-filters-ads = الإعلانات والمتعقّبات
dns-filters-adult = مواقع البالغين
dns-keeps-nothing = يقول إنه لا يحتفظ بأي سجلات
dns-keeps-anonymous = يقول إنه لا يحتفظ بعناوين المستخدمين
dns-keeps-day = يقول إنه يحذف سجلاته بعد نحو يوم
dns-keeps-two-days = يقول إنه يحتفظ بعنوانك حتى يومين
dns-keeps-yours = يحتفظ بما تختاره أنت في حسابك لديه
dns-keeps-unclear = لا يوضّح ما الذي يحتفظ به

dns-variant-unfiltered = دون حجب
dns-variant-security = دون مواقع ضارة
dns-variant-family = للعائلة
dns-variant-ads = دون إعلانات

dns-milliseconds = { $amount } م.ث
dns-average = متوسط الوقت
dns-average-about = مدة انتظار البرامج، بما فيها الإجابات من الذاكرة
dns-from-memory = من الذاكرة
dns-from-memory-about = { $cached } من { $count } عمليات بحث لم تحتج إلى خادم
dns-answered = أُجيب عنها
dns-reused = إعادة استخدام الاتصال
dns-last = آخر بحث
dns-address = العنوان
dns-unencrypted = غير مشفّر
dns-status = الحالة
dns-provider = المزوّد
dns-protocol = البروتوكول
dns-cold = البحث الأول
dns-warm = عادةً
dns-none-yet = لا شيء بعد

dns-title = { "\u200F" }DNS المشفّر
dns-about = تبحث البرامج عن عنوان كل خادم باسمه، وتستطيع شبكتك قراءة ذلك وتغييره ما لم يكن مشفّرًا. مع التشفير لا يرى الأسماء إلا المزوّد الذي تختاره.
dns-on = تشفير البحث عن الأسماء
dns-on-question = أتريد تفعيل DNS المشفّر؟
dns-on-about = { $change } إيقافه أو إزالة Linux Snitch يعيد كل شيء كما كان.
dns-on-plain = الخوادم التي اخترتها لا تستخدم التشفير.
dns-turn-on = تفعيل
dns-servers = الخوادم
dns-servers-about = يجيب الخادم الثاني عندما لا يجيب الأول. وإن لم يجب أي منهما فلن يُعثر على الأسماء: لا يجري البحث عنها أبدًا دون تشفير بدلًا من ذلك.
dns-first = الخادم الأول
dns-second = الخادم الثاني
dns-none = لا شيء
dns-custom = خادم خاص بك
dns-custom-server = العنوان، مثل https://… أو sdns://…
dns-id = معرّف إعداداتك في NextDNS
dns-website = ما يقوله عن الخصوصية
dns-apply = تطبيق
dns-revert = تجاهل
dns-test = اختبار
dns-test-about = هل يجيب، وبأي سرعة؟
dns-testing = جارٍ الاختبار…
dns-test-good = يجيب. البحث الأول { $cold }، ثم { $warm } عادةً.
dns-test-bad = لا يجيب: { $problem }

dns-speed = السرعة
dns-speed-test = اختبار السرعة
dns-speed-test-about = يسأل كل مزوّد عن example.com بضع مرات ويقارن بينها
dns-speed-start = بدء
dns-speed-stop = إيقاف
dns-speed-progress = اختُبر { $done } من { $count }
dns-speed-use = استخدام
dns-speed-used = مستخدم
dns-speed-failed = لا إجابة

dns-network = الأسماء في هذه الشبكة
dns-network-about = أسماء الأجهزة في شبكتك، وما تعلنه شبكة VPN، يجري البحث عنها هناك دون تشفير.
dns-local = نطاقات أخرى لشبكتك، مثل corp.example
dns-network-servers = خوادم الشبكة
dns-pause = فتح صفحة تسجيل الدخول
dns-pause-about = تحتاج إليها شبكات الفنادق والقطارات كثيرًا. يجري البحث عن الأسماء في الشبكة دون تشفير لمدة خمس دقائق.
dns-pause-start = إيقاف مؤقت
dns-pause-end = متابعة
dns-pause-until = متوقف مؤقتًا حتى { $time }

dns-log = السجل
dns-log-about = لمعرفة سبب عدم العثور على شيء. يسرد المواقع التي تزورها، لذا يبقى في الذاكرة فقط ويتوقف تلقائيًا بعد ساعة.
dns-log-show = عرض السجل
dns-log-empty = لا عمليات بحث بعد
dns-log-off = السجل متوقف
dns-log-time = الوقت
dns-log-request = الطلب
dns-log-name = الاسم
dns-log-from = أجاب عنه
dns-log-duration = المدة
dns-log-result = النتيجة
dns-log-message = الرسالة
dns-log-cache = الذاكرة
dns-log-local = هذا الجهاز
dns-log-network = الشبكة
dns-flush = نسيان الإجابات
dns-flushed = نُسيت كل الإجابات.
dns-copy = نسخ

dns-cli-off = متوقف
dns-cli-on = مفعّل
dns-cli-waits = مفعّل، لكنه لا يعمل
dns-cli-off-about = لتفعيله: snitchctl dns on
dns-cli-change = ما سيتغيّر
dns-cli-turned-on = فُعّل DNS المشفّر. قد يستغرق ذلك بضع ثوانٍ.
dns-cli-turned-off = أُوقف DNS المشفّر. عاد ما تغيّر كما كان.
dns-cli-chosen = المختار: { $servers }
dns-cli-logs = السجلات
dns-cli-filters = الحجب
dns-cli-not-a-protocol = «{ $word }» ليس بروتوكولًا. المتاح: { $protocols }
dns-cli-log-on = السجل مفعّل لمدة ساعة. انظر: snitchctl dns log
