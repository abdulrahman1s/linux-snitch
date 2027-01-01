# التنبيهات والقواعد وقوائم الحظر والملفات الشخصية والإعدادات

manage-allow = سماح
manage-deny = حظر
manage-ask = سؤال
manage-add = إضافة
manage-save = حفظ
manage-cancel = إلغاء
manage-delete = حذف
manage-undo = تراجع
manage-comma = ،
manage-and-more = { $count ->
    [one] { "\u200F" }{ $list } وواحد آخر
    [two] { "\u200F" }{ $list } واثنان آخران
    [few] { "\u200F" }{ $list } و{ $count } آخرون
   *[other] { "\u200F" }{ $list } و{ $count } غيرها
}
manage-failed = تعذّر ذلك: { $problem }

manage-any-app = أي تطبيق
manage-server-any = أي خادم
manage-server-local = الشبكة المحلية
manage-server-multicast = مجموعات في الشبكة المحلية (بث متعدد)
manage-server-broadcast = كل من في الشبكة المحلية (بث عام)
manage-server-domains = { "\u200F" }{ $list } مع النطاقات الفرعية
manage-kind-domains = نطاقات
manage-kind-hosts = أسماء مضيفين
manage-kind-addresses = عناوين IP
manage-outgoing = صادر
manage-incoming = وارد
manage-port = المنفذ { $port }
manage-protocol-other = بروتوكولات أخرى
manage-by-user = المستخدم { $user }
manage-in-profile = في الملف الشخصي { $profile }

manage-until-quit = حتى إغلاق البرنامج
manage-until-restart = حتى إعادة تشغيل الجهاز
manage-expired = انتهت مدتها
manage-minutes-left = { $count ->
    [one] بقيت دقيقة
    [two] بقيت دقيقتان
    [few] بقيت { $count } دقائق
   *[other] بقيت { $count } دقيقة
}
manage-hours-left = { $count ->
    [one] بقيت ساعة
    [two] بقيت ساعتان
    [few] بقيت { $count } ساعات
   *[other] بقيت { $count } ساعة
}
manage-days-left = { $count ->
    [one] بقي يوم
    [two] بقي يومان
    [few] بقيت { $count } أيام
   *[other] بقي { $count } يومًا
}

manage-sort-name = حسب الخادم
manage-sort-created = الأحدث أولًا
manage-sort-used = الأحدث استخدامًا أولًا

manage-error-no-server = أدخل خادمًا واحدًا على الأقل.
manage-error-name = «{ $text }» ليس اسم خادم. يبدو الاسم هكذا: example.com
manage-error-address-not-name = «{ $text }» عنوان IP. اختر «عناوين IP» نوعًا للخادم.
manage-error-address = «{ $text }» ليس عنوان IP ولا مجالًا من العناوين. أمثلة: ⁦10.0.0.1⁩ أو ⁦10.0.0.0/8⁩ أو ⁦10.0.0.1-10.0.0.9⁩
manage-error-port = «{ $text }» ليس منفذًا. أدخل رقمًا من 1 إلى 65535، أو مجالًا مثل ⁦8000-8100⁩
manage-error-no-ports = المنافذ لبروتوكولي TCP وUDP فقط. اترك المنفذ فارغًا أو اختر بروتوكولًا آخر.
manage-error-user = لا يوجد مستخدم باسم «{ $text }» على هذا الجهاز.

# التنبيهات
alert-title = تنبيه اتصال
alert-question = يريد { $app } الاتصال بـ { $server }
alert-question-incoming = يريد { $server } الاتصال بـ { $app } على هذا الجهاز
alert-via = شُغّل من { $app }
alert-choice-domain = { "\u200F" }{ $domain } وكل ما يتبعه
alert-choice-host = { "\u200F" }{ $host } فقط
alert-choice-address = العنوان { $address } فقط
alert-this-port = { "\u200F" }{ $port } فقط
alert-duration = المدة
alert-profile = في { $profile } فقط
alert-details = التفاصيل
alert-address = عنوان IP
alert-place = المكان
alert-program = ملف البرنامج
alert-process-id = رقم العملية
alert-started-in = شُغّل من
alert-before = السؤال السابق
alert-next = السؤال التالي
alert-minimize = القرار لاحقًا
alert-position = { "\u200F" }{ $number } من { $count }
alert-waiting = { $count ->
    [one] اتصال واحد ينتظر
    [two] اتصالان ينتظران
    [few] { "\u200F" }{ $count } اتصالات تنتظر
   *[other] { "\u200F" }{ $count } اتصالًا ينتظر
}
alert-allowed-in = { $count ->
    [zero] سيُسمح به الآن دون إجابة
    [one] سيُسمح به بعد ثانية دون إجابة
    [two] سيُسمح به بعد ثانيتين دون إجابة
    [few] سيُسمح به بعد { $count } ثوانٍ دون إجابة
   *[other] سيُسمح به بعد { $count } ثانية دون إجابة
}
alert-denied-in = { $count ->
    [zero] سيُحظر الآن دون إجابة
    [one] سيُحظر بعد ثانية دون إجابة
    [two] سيُحظر بعد ثانيتين دون إجابة
    [few] سيُحظر بعد { $count } ثوانٍ دون إجابة
   *[other] سيُحظر بعد { $count } ثانية دون إجابة
}

duration-once = هذه المرة فقط
duration-quit = حتى إغلاق البرنامج
duration-hour = لمدة ساعة
duration-day = لمدة يوم
duration-week = لمدة أسبوع
duration-restart = حتى إعادة تشغيل الجهاز
duration-forever = دائمًا

# قائمة القواعد
rules-search = البحث في القواعد
rules-sort = ترتيب القواعد
rules-add = قاعدة جديدة
rules-only = { "\u200F" }{ $app } فقط · عرض الكل
rules-none = لا توجد قواعد بعد
rules-none-about = أجب عن تنبيه، أو استخدم المفاتيح في قائمة الاتصالات، أو أضف قاعدة هنا.
rules-not-found = لا توجد قاعدة مطابقة
rules-enabled = القاعدة مفعّلة
rules-more = المزيد
rules-edit = تعديل…
rules-copy = تكرار…
rules-delete = حذف
rules-deleted = حُذفت قاعدة { $app }
rules-badge-factory = مدمجة
rules-badge-factory-about = يحتاج النظام إلى هذا الاتصال. يمكن إيقاف القاعدة، لا تغييرها.
rules-badge-system = النظام
rules-badge-system-about = مصدرها إعدادات هذا الجهاز، ولا تُغيَّر إلا من هناك.
rules-badge-priority = أولوية
rules-badge-priority-about = تسبق كل القواعد التي بلا أولوية.

# قواعد يمكن الاستغناء عنها
tidy-title = ترتيب القواعد
tidy-needless = { $count ->
    [zero] لا توجد قواعد زائدة
    [one] قاعدة واحدة لا حاجة إليها
    [two] قاعدتان لا حاجة إليهما
    [few] { "\u200F" }{ $count } قواعد لا حاجة إليها
   *[other] { "\u200F" }{ $count } قاعدة لا حاجة إليها
}
tidy-unused = { $count ->
    [zero] لا توجد قواعد مهملة
    [one] قاعدة واحدة لم تُستخدم منذ مدة طويلة
    [two] قاعدتان لم تُستخدما منذ مدة طويلة
    [few] { "\u200F" }{ $count } قواعد لم تُستخدم منذ مدة طويلة
   *[other] { "\u200F" }{ $count } قاعدة لم تُستخدم منذ مدة طويلة
}
tidy-needless-title = لا حاجة إليها
tidy-needless-about = من دون هذه القواعد يبقى كل قرار كما هو الآن.
tidy-unused-title = لم تُستخدم منذ مدة طويلة
tidy-unused-about = { $count ->
    [few] لم تُستخدم في آخر { $count } أيام. قد تظل تحميك، فراجع كلًّا منها.
   *[other] لم تُستخدم في آخر { $count } يومًا. قد تظل تحميك، فراجع كلًّا منها.
}
tidy-redundant = قاعدة أخرى تقرّر الأمر نفسه: { $rule }
tidy-no-profile = لا تسري أبدًا، لأن ملفها الشخصي غير موجود.
tidy-never-used = لم تُستخدم قط
tidy-last-used = { $count ->
    [one] آخر استخدام قبل يوم
    [two] آخر استخدام قبل يومين
    [few] آخر استخدام قبل { $count } أيام
   *[other] آخر استخدام قبل { $count } يومًا
}
tidy-more = { $count ->
    [one] وقاعدة أخرى
    [two] وقاعدتان أخريان
    [few] و{ $count } قواعد أخرى
   *[other] و{ $count } قاعدة أخرى
}
tidy-remove = إزالة
tidy-remove-all = إزالة الكل
tidy-removed = { $count ->
    [zero] لم تُزل أي قاعدة
    [one] أُزيلت قاعدة واحدة
    [two] أُزيلت قاعدتان
    [few] أُزيلت { $count } قواعد
   *[other] أُزيلت { $count } قاعدة
}
tidy-stopped = { $count ->
    [one] توقفت الإزالة بعد قاعدة واحدة: { $problem }
    [two] توقفت الإزالة بعد قاعدتين: { $problem }
    [few] توقفت الإزالة بعد { $count } قواعد: { $problem }
   *[other] توقفت الإزالة بعد { $count } قاعدة: { $problem }
}

editor-new = قاعدة جديدة
editor-edit = تعديل القاعدة
editor-action = الإجراء
editor-app = التطبيق
editor-process = ملف البرنامج
editor-any-process = أي ملف لهذا التطبيق
editor-connections = الاتصالات
editor-direction = الاتجاه
editor-both-directions = كلا الاتجاهين
editor-server = الخادم
editor-domains = نطاقات، مثل example.com
editor-hosts = أسماء مضيفين، مثل www.example.com
editor-addresses = عناوين، مثل ⁦10.0.0.0/8⁩
editor-protocol = البروتوكول
editor-any-protocol = أي بروتوكول
editor-ports = منفذ أو مجال (فارغ: أي منفذ)
editor-user = المستخدم
editor-validity = السريان
editor-time = المدة
editor-profile = الملف الشخصي
editor-all-profiles = في كل الملفات الشخصية
editor-priority = أولوية
editor-priority-about = تسبق القواعد الأكثر تحديدًا. نادرًا ما تلزم.
editor-enabled-about = القاعدة الموقوفة لا أثر لها.
editor-notes = ملاحظات
editor-error-twice = توجد قاعدة أخرى لهذه الاتصالات نفسها ({ $action }). عدّل تلك القاعدة بدلًا من هذه.

# قوائم الحظر
lists-title = قوائم الحظر
lists-about = ما في القائمة محظور على كل التطبيقات. قاعدتك للنطاق نفسه تسبقها.
lists-none = لا توجد قوائم بعد
lists-add = إضافة قائمة…
lists-add-about = ملف نصي في كل سطر منه نطاق أو عنوان IP أو مجال عناوين، أو بصيغة ⁦/etc/hosts⁩.
lists-add-this = إضافة { $name }
lists-topic-ads = اقتراحات: الإعلانات والتتبع
lists-topic-malware = اقتراحات: البرمجيات الخبيثة
lists-topic-fraud = اقتراحات: الاحتيال
lists-suggested-about = يديرها آخرون. كل قائمة تضيفها تزيد احتمال حظر شيء تريده.
lists-enabled = القائمة مفعّلة
lists-url = العنوان (https)
lists-name = الاسم (اختياري)
lists-names = الأسماء في القائمة تعني
lists-names-about = القوائم بصيغة ⁦/etc/hosts⁩ تعني المضيف وحده دائمًا.
lists-interval = التحديث
lists-update = التحديث الآن
lists-delete = إزالة القائمة
lists-deleted = أُزيلت { $name }

list-names-domains = النطاق وكل ما يتبعه
list-names-hosts = المضيف نفسه فقط
list-hourly = كل ساعة
list-daily = كل يوم
list-weekly = كل أسبوع
list-never = أبدًا
list-size = { $count ->
    [zero] لا مدخلات
    [one] مدخل واحد
    [two] مدخلان
    [few] { "\u200F" }{ $count } مدخلات
    [many] { "\u200F" }{ $count } مدخلًا
   *[other] { "\u200F" }{ $count } مدخل
}
list-not-loaded = لم تُحمّل بعد
list-updated = حُدّثت { $when }
list-problem = فشل آخر تحديث: { $problem }
list-error-url = أدخل عنوانًا يبدأ بـ ⁦https://⁩
list-error-twice = هذه القائمة موجودة بالفعل: { $name }.
list-about-ads-careful = الإعلانات والتتبع، مع الحرص على سلامة الصفحات
list-about-ads = الإعلانات والتتبع وجمع بيانات الاستخدام
list-about-ads-malware = الإعلانات والبرمجيات الخبيثة
list-about-threats = البرمجيات الخبيثة والاحتيال والتصيّد. كبيرة جدًا
list-about-mining = صفحات تعدين العملات المشفّرة
list-about-hijacked = شبكات يديرها مجرمون
list-about-ads-small = خوادم إعلانات معروفة. صغيرة وتُراجَع يدويًا
list-about-ads-careful-large = الإعلانات والتتبع. كبيرة، مع الحرص على سلامة الصفحات
list-about-ads-apps = الإعلانات والتتبع، داخل التطبيقات أيضًا. نادرًا ما تُحدَّث
list-about-malware = مواقع تنشر البرمجيات الخبيثة، من URLhaus عبر malware-filter
list-about-fraud = متاجر مزيفة وتصيّد وفخاخ اشتراكات. معظمها بولندي

# مجموعات القواعد
groups-title = مجموعات القواعد
groups-about = يحدّثها آخرون. قواعدك وقوائم الحظر لديك تسبقها دائمًا.
groups-add = الاشتراك في قواعد…
groups-add-about = ملف قواعد لبرنامج Little Snitch ‏(⁦.lsrules⁩)، أو ما كتبه الأمر «⁦snitchctl rules export⁩». من يديره يستطيع تغييره في أي وقت.
groups-enabled = المجموعة مفعّلة
groups-delete = إلغاء الاشتراك
groups-may-allow = يمكنها السماح أيضًا
groups-may-allow-about = وإلا فلا يُعمل إلا بقواعدها التي تحظر. فعّل هذا فقط إن كنت تثق بمن يديرها.
groups-ignored = متجاهَلة
groups-more = { $count ->
    [zero] لا قواعد أخرى
    [one] قاعدة أخرى، يعثر عليها البحث.
    [two] قاعدتان أخريان، يعثر عليهما البحث.
    [few] { $count } قواعد أخرى، يعثر عليها البحث.
    [many] { $count } قاعدة أخرى، يعثر عليها البحث.
   *[other] { $count } قاعدة أخرى، يعثر عليها البحث.
}
group-size = { $count ->
    [zero] لا قواعد
    [one] قاعدة واحدة
    [two] قاعدتان
    [few] { $count } قواعد
    [many] { $count } قاعدة
   *[other] { $count } قاعدة
}
group-ignored = { $count ->
    [zero] لا قواعد متجاهَلة
    [one] قاعدة واحدة تسمح أو تسأل، وهي متجاهَلة
    [two] قاعدتان تسمحان أو تسألان، وهما متجاهَلتان
    [few] { $count } قواعد تسمح أو تسأل، وهي متجاهَلة
    [many] { $count } قاعدة تسمح أو تسأل، وهي متجاهَلة
   *[other] { $count } قاعدة تسمح أو تسأل، وهي متجاهَلة
}
group-skipped = { $count ->
    [zero] كل القواعد صالحة هنا: { $reasons }
    [one] قاعدة واحدة لا تصلح هنا: { $reasons }
    [two] قاعدتان لا تصلحان هنا: { $reasons }
    [few] { $count } قواعد لا تصلح هنا: { $reasons }
    [many] { $count } قاعدة لا تصلح هنا: { $reasons }
   *[other] { $count } قاعدة لا تصلح هنا: { $reasons }
}

# الملفات الشخصية
profiles-title = الملفات الشخصية
profiles-about = يمكن أن تتبع القاعدة ملفًا شخصيًا فلا تسري إلا وهو نشط. القواعد التي بلا ملف تسري دائمًا.
profiles-add = إضافة ملف شخصي…
profiles-no-profile = بلا ملف شخصي
profiles-no-profile-about = تسري القواعد التي بلا ملف شخصي فقط
profiles-activate = التبديل إلى هذا الملف الشخصي
profiles-name = الاسم
profiles-mode = الوضع
profiles-usual-mode = كما في الإعدادات
profiles-rules = { $count ->
    [zero] لا قواعد
    [one] قاعدة واحدة
    [two] قاعدتان
    [few] { "\u200F" }{ $count } قواعد
   *[other] { "\u200F" }{ $count } قاعدة
}
profiles-network = التبديل إليه في { $name }
profiles-network-now = هذا الجهاز متصل بها الآن
profiles-delete = حذف الملف الشخصي
profiles-delete-question = حذف { $name }؟
profiles-delete-about = { $count ->
    [zero] لا تتبعه أي قواعد.
    [one] ستُحذف أيضًا القاعدة التابعة له.
    [two] ستُحذف أيضًا القاعدتان التابعتان له.
    [few] ستُحذف أيضًا { $count } قواعد تابعة له.
   *[other] ستُحذف أيضًا { $count } قاعدة تابعة له.
}
profile-error-empty = أدخل اسمًا.
profile-error-taken = يوجد بالفعل ملف شخصي باسم { $name }.

# الإعدادات
settings-mode = الاتصالات التي بلا قاعدة
settings-mode-about = ما يحدث لاتصال لا تخصّه قاعدة ولا قائمة حظر.
settings-mode-alert = السؤال كل مرة. ينتظر الاتصال الإجابة
settings-mode-silent-allow = السماح به وإدراجه ضمن غير المؤكدة
settings-mode-silent-deny = حظره وإدراجه ضمن غير المؤكدة
settings-mode-of-profile = الملف الشخصي { $profile } نشط، لذا فالوضع الآن: { $mode }.
settings-alerts = التنبيهات
settings-seconds = ثواني انتظار الإجابة
settings-seconds-about = كثير من البرامج يتوقف عن المحاولة بعد دقيقة أو دقيقتين
settings-default = دون إجابة
settings-incoming = السؤال عن الاتصالات الواردة
settings-incoming-about = عند الإيقاف يُسمح بما ليس له قاعدة منها
settings-new-apps = الإشعار بالتطبيقات الجديدة
settings-new-apps-about = إشعار صغير عند أول اتصال لتطبيق بالإنترنت، ما لم تُسأل عنه أصلًا
settings-confirm = طلب كلمة المرور
settings-confirm-about = كي لا تستطيع برامج أخرى تغيير هذا نيابةً عنك
settings-confirm-never = أبدًا
settings-confirm-changes = للتغييرات التي تسمح بالمزيد
settings-confirm-always = وللإجابة عن التنبيهات أيضًا

settings-history = السجل
settings-days = أيام الاحتفاظ
settings-days-about = تُزال الاتصالات وحركة البيانات الأقدم
settings-look = المظهر
settings-transparent = خلفية شفافة
settings-transparent-about = يُظهر سطح المكتب خلف هذه النافذة. تسهل القراءة إن كان سطح المكتب يطمس ما خلفها. ولا تتغير التنبيهات.
settings-home = مكان هذا الجهاز
settings-home-about = حيث تبدأ الخطوط على الخريطة. يُقدَّر تقريبًا من المنطقة الزمنية ما لم تحدده.
settings-home-by-hand = تحديده يدويًا
settings-latitude = خط العرض (الشمال موجب)
settings-longitude = خط الطول (الشرق موجب)
settings-error-degrees = أدخل رقمًا من ⁦-{ $limit }⁩ إلى { $limit }.
settings-icons = أيقونات المواقع
settings-icons-about = تُجلب من المواقع نفسها، ومن المواقع المسموح بها فقط. لا تعلم أي خدمة أخرى بذلك.
settings-private = إبقاء السجل خاصًا
settings-private-about = يحتاج كل برنامج إلى كلمة المرور ليرى الخوادم التي جرى الاتصال بها. من دون هذا يستطيع أي برنامج تشغّله أن يقرأها.
settings-private-minutes = السؤال مجددًا بعد
settings-private-minutes-about = عدد الدقائق التي لا تُطلب فيها كلمة المرور مجددًا في الطرفية نفسها أو عند فتح هذه النافذة من جديد. 0 يعني السؤال في كل مرة.

backup-title = النسخ الاحتياطي
backup-about = القواعد وقوائم الحظر والملفات الشخصية والإعدادات في ملف واحد. يكشف الملف التطبيقات التي تستخدمها والخوادم التي تتصل بها، فلا تشاركه مع أحد. لا يشمل السجل.
backup-save = حفظ نسخة احتياطية…
backup-save-about = لا يستطيع قراءة الملف إلا المستخدم الحالي
backup-saved = حُفظت النسخة الاحتياطية: { $content }
backup-restore = استعادة…
backup-restore-about = تعرض محتوى النسخة قبل تغيير أي شيء
backup-question = استعادة هذه النسخة الاحتياطية؟
backup-from = بتاريخ { $date }
backup-restore-now = استعادة
backup-add = إضافتها إلى الموجود
backup-add-about = يبقى كل ما لديك الآن كما هو، ومنه الإعدادات
backup-replace = استبدال الموجود
backup-replace-about = يُزال ما لديك منها أولًا. تبقى القواعد التي تنتهي بإغلاق برنامج أو إعادة التشغيل
backup-restored = استُعيدت النسخة الاحتياطية
backup-not-local = اختر مجلدًا على هذا الجهاز.

# Asking a language model about a connection
ask-button = اسأل الذكاء الاصطناعي عنه
ask-send = إرسال
ask-again = اسأل مجددًا
ask-retry = حاول مجددًا
ask-sent = ما الذي يُرسل؟
ask-asks = يُوجَّه السؤال إلى { $server }
ask-asks-here = يُوجَّه السؤال إلى هذا الجهاز
ask-asking = بانتظار الإجابة…
ask-answered = وصلت إجابة الذكاء الاصطناعي
ask-by-ai = الإجابات من كتابة الذكاء الاصطناعي وقد تكون خاطئة.
ask-from-before = تعود هذه الإجابة إلى: { $time }.
ask-what = ما هو على الأرجح
ask-deny = إذا حظرته
ask-assessment = التقييم
ask-notice = يُرسل هذا إلى { $server } الآن وكلما سألت عن اتصال. لا يُرسل اسمك ولا اسم هذا الجهاز ولا العناوين داخل شبكتك. هذا هو نص ما يُرسل:

ask-title = سؤال الذكاء الاصطناعي
ask-about = يضيف إلى التنبيهات وإلى تفاصيل الاتصال زرًا يسأل نموذجًا لغويًا عن الغرض من الاتصال. لا يُرسل أي سؤال إلا عندما تضغط الزر، وإلى الخادم الذي تختاره فقط.
ask-on = سؤال الذكاء الاصطناعي عن الاتصالات
ask-on-about = يعمل بنموذج على هذا الجهاز أو بخدمة على الإنترنت
ask-server = الخادم
ask-server-other = خادم آخر
ask-server-here = { "\u200F" }{ $name } (على هذا الجهاز)
ask-address = العنوان
ask-key = مفتاح API، إن كان الخادم يطلبه
ask-key-saved = مفتاح API (محفوظ في حلقة المفاتيح)
ask-key-memory = مفتاح API (حتى إغلاق Linux Snitch فقط)
ask-key-remove = إزالة المفتاح
ask-no-keyring = تعذّر حفظ المفتاح في حلقة المفاتيح، لذا سينساه Linux Snitch عند إغلاقه.
ask-model = النموذج
ask-model-choose = اختيار
ask-no-models = لا توجد نماذج على الخادم بعد.
ask-try = تجربة
ask-try-about = تسأل عن اتصال غير حقيقي
ask-try-button = اسأل
ask-works = الإعداد سليم. الإجابة: { $answer }

ask-error-address = هذا ليس عنوان خادم. مثال على عنوان صحيح: ⁦https://example.com/v1⁩
ask-error-http = دون https يستطيع آخرون قراءة الأسئلة والمفتاح. لا يُسمح بذلك إلا لهذا الجهاز والشبكة المحلية.
ask-error-key-form = لا يمكن أن يكون هذا مفتاحًا. يتكوّن المفتاح من حروف لاتينية وأرقام ورموز دون مسافات.
ask-error-key-stays = تعذّرت إزالة المفتاح من حلقة المفاتيح.
ask-error-no-model = اختر نموذجًا أولًا.
ask-error-not-running = لا أحد يجيب على هذا الجهاز. هل البرنامج الذي يشغّل النموذج يعمل؟
ask-error-unreachable = تعذّر الوصول إلى { $server }. هل العنوان صحيح، وهل أنت متصل بالإنترنت؟
ask-error-certificate = الاتصال بـ { $server } غير آمن لأن شهادته غير صالحة.
ask-error-slow = استغرقت الإجابة وقتًا أطول من اللازم. قد يكون نموذج أصغر أسرع.
ask-error-key = لا يقبل الخادم مفتاح API. تحقّق منه في الإعدادات.
ask-error-model = لا يعرف الخادم هذا النموذج. اختر غيره في الإعدادات.
ask-error-model-name = لا يعرف الخادم النموذج { $model }.
ask-error-credit = الأسئلة كثيرة أو نفد الرصيد. حاول لاحقًا أو راجع حسابك لدى الخدمة.
ask-error-elsewhere = يحيلنا الخادم إلى عنوان آخر قد يكون لأي أحد. أدخل العنوان الصحيح في الإعدادات.
ask-error-page = لا شيء لدى الخادم في هذا العنوان. غالبًا ما تنتهي العناوين بـ ⁦/v1⁩
ask-error-refused = رفض الخادم السؤال (الخطأ { $code }).
ask-error-broken = لدى الخادم مشكلة (الخطأ { $code }). حاول لاحقًا.
ask-error-large = كانت الإجابة أطول بكثير من اللازم.
ask-error-unreadable = تعذّرت قراءة الإجابة. قد يكون نموذج آخر أفضل.
ask-error-locked = المفتاح في حلقة المفاتيح، وهي ما زالت مقفلة. حاول مجددًا وافتحها.

# Invented, for the demo.
ask-demo-what = { $server } يعود على الأرجح إلى مطوّري { $app } أو إلى خدمة يستخدمونها. كثيرًا ما تبحث التطبيقات هناك عن التحديثات وتجلب إعداداتها.
ask-demo-deny = ينبغي أن يبقى { $app } يعمل. قد لا يعلم بالتحديثات، وقد تتوقف بعض ميزاته التي تحتاج إلى الإنترنت.
ask-demo-assessment = هذا معتاد في تطبيق من هذا النوع، ولا شيء فيه يبدو غريبًا.
