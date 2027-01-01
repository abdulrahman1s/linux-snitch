unit-b = بايت
unit-kb = ك.ب
unit-mb = م.ب
unit-gb = ج.ب
unit-tb = ت.ب
unit-pb = ب.ب
per-second = { $amount }/ث

ago-now = الآن
ago-seconds = { $count ->
    [one] منذ ثانية
    [two] منذ ثانيتين
    [few] منذ { $count } ثوانٍ
   *[other] منذ { $count } ثانية
}
ago-minutes = { $count ->
    [one] منذ دقيقة
    [two] منذ دقيقتين
    [few] منذ { $count } دقائق
   *[other] منذ { $count } دقيقة
}
ago-hours = { $count ->
    [one] منذ ساعة
    [two] منذ ساعتين
    [few] منذ { $count } ساعات
   *[other] منذ { $count } ساعة
}
ago-days = { $count ->
    [one] أمس
    [two] منذ يومين
    [few] منذ { $count } أيام
   *[other] منذ { $count } يومًا
}

mode-alert = التنبيه
mode-silent-allow = صامت: سماح
mode-silent-deny = صامت: حظر

app-unknown = عملية غير معروفة
app-kernel = نواة لينكس

problem-ebpf = لا يمكن التعرّف على البرامج: لم تقبل هذه النواة برنامج eBPF.
problem-queue = لا يمكن تعليق الاتصالات أو حظرها: طابور netfilter غير متاح.
problem-names = الأسماء التي يبحث عنها systemd-resolved غير متاحة.
problem-password-refused = لم تُدخَل كلمة المرور، لذا لم يتغيّر شيء.
problem-password-nowhere = يتطلب هذا كلمة المرور، ولا شيء هنا يستطيع طلبها. استخدم sudo مع snitchctl.
problem-password-missing = يتطلب هذا كلمة المرور، لكن polkit غير مثبّت أو لا يعمل.
problem-locked = لا تظهر الخوادم التي اتصلت بها تطبيقاتك إلا بعد إدخال كلمة المرور.
server-hidden = خادم مخفي

factory-kernel = النواة نفسها، مثل WireGuard
factory-icmp = أوامر ping ورسائل الشبكة
factory-multicast = يعثر على الأجهزة في الشبكة المحلية
factory-broadcast = يعثر على الأجهزة في الشبكة المحلية
factory-names = يبحث عن أسماء الخوادم لكل التطبيقات
factory-network = يتصل بالشبكات
factory-time = يضبط الساعة
factory-self = قوائم الحظر وأيقونات المواقع

# محتوى النسخة الاحتياطية وأسباب تعذّر قراءتها
backup-rules = { $count ->
    [zero] لا قواعد
    [one] قاعدة واحدة
    [two] قاعدتان
    [few] { "\u200F" }{ $count } قواعد
   *[other] { "\u200F" }{ $count } قاعدة
}
backup-lists = { $count ->
    [zero] لا قوائم حظر
    [one] قائمة حظر واحدة
    [two] قائمتا حظر
    [few] { "\u200F" }{ $count } قوائم حظر
   *[other] { "\u200F" }{ $count } قائمة حظر
}
backup-groups = { $count ->
    [one] مجموعة قواعد واحدة
    [two] مجموعتا قواعد
    [few] { $count } مجموعات قواعد
   *[other] { $count } مجموعة قواعد
}
backup-profiles = { $count ->
    [zero] لا ملفات شخصية
    [one] ملف شخصي واحد
    [two] ملفان شخصيان
    [few] { "\u200F" }{ $count } ملفات شخصية
   *[other] { "\u200F" }{ $count } ملفًا شخصيًا
}
backup-settings = الإعدادات
backup-empty = لا شيء
backup-other = هذه ليست نسخة احتياطية من Linux Snitch.
backup-newer = هذه النسخة الاحتياطية من إصدار أحدث من Linux Snitch. حدّث Linux Snitch لاستعادتها.
backup-broken = الملف تالف أو عُدّل يدويًا: { $problem }
backup-too-large = هذا أكبر من أن يكون نسخة احتياطية.

# سبب عدم استخدام قاعدة من مجموعة
skip-program = { $count } عن برامج ماك
skip-kind = { $count } عن شيء لا يُميَّز هنا
skip-priority = { $count } ذات أولوية
skip-elsewhere = { $count } عن مستخدم أو ملف شخصي أو وقت في جهاز آخر
skip-loopback = { $count } عن هذا الجهاز نفسه
skip-unknown = { $count } غير مفهومة

log-left-out = و{ $count } غيرها في اللحظة نفسها
log-too-old = الخدمة أقدم من هذا البرنامج ولا تحتفظ بسجل بعد. أعد تشغيلها بالأمر “systemctl restart linux-snitch”.
