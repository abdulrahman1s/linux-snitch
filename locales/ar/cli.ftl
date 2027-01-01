# الأمر snitchctl. أسماء الأوامر والخيارات لا تُترجم.
cli-help =
    يعرض snitchctl ما يفعله linux-snitch ويغيّره.

    الاستخدام: snitchctl COMMAND [OPTIONS]

      status                       الوضع والملف الشخصي وحركة البيانات والمشكلات
      connections [TEXT]           كل الاتصالات، أو اتصالات تطبيق أو خادم
      log                          سطر لكل اتصال من الاتصالات الأخيرة مع وقته:
          --follow                 متابعة الجديد منها
          --denied, --app NAME
      watch [--alerts]             الاتصالات لحظة إنشائها، والتطبيقات الجديدة.
                                   ومع --json سطر كل ثانية للوحات
      alerts                       ما ينتظر إجابة
      answer ALERT allow|deny      الإجابة عنه، للنطاق وبشكل دائم، أو:
          --host | --domain | --any, --this-port
          --for once|quit|restart|hour|forever
      mode [alert|silent-allow|silent-deny]
                                   ما يحدث للاتصالات التي لا قاعدة لها
      pause [MINUTES]              السماح بكل الاتصالات الصادرة لمدة 10 دقائق، أو حتى
                                   1440. أما الواردة فتُعامَل كالمعتاد
      resume                       إنهاء ذلك الآن
      profile [NAME|none]          عرض الملفات الشخصية أو التبديل إلى أحدها
      rules [list]
      rules check                  القواعد التي يمكن الاستغناء عنها وسبب ذلك، دون تغيير شيء
      rules add allow|deny|ask     إضافة قاعدة:
          --app ID, --process PATH, --in, --out
          --domain NAME, --host NAME, --address RANGE, --local
          --port FROM-TO, --protocol tcp|udp|icmp
          --profile NAME, --priority, --note TEXT
      rules enable|disable|delete ID
      rules export, rules import FILE
      lists [list]
      lists add NAME URL           إضافة قائمة حظر: --hosts, --hours NUMBER
      lists enable|disable|delete|update ID
      groups [list]
      groups add NAME URL          الاشتراك في ملف قواعد، لا تفعل إلا الحظر:
          --hours NUMBER, --may-allow
      groups show ID               قواعدها، وما تعذّر استخدامه
      groups enable|disable|delete|update ID
      groups may-allow|only-deny ID
      limits [list]                حدود البيانات وما استُهلك منها
      limits add warn|block SIZE day|week|month
                                   تحذير أو قطع الإنترنت عند حجم مثل 5GB:
          --app ID, --start DAY    (من 1 إلى 31، أو من monday إلى sunday)
      limits enable|disable|delete ID
      limits allow|block ID        السماح بالمزيد حتى نهاية الفترة، أو إلغاء ذلك
      dns [status]                 نظام DNS المشفّر: الخوادم وسرعتها وحالتها
      dns on, dns off              تغيير إعدادات DNS في هذا الجهاز، وإعادتها
      dns providers                المزوّدون المعروفون وما يقولونه عن أنفسهم
      dns set SERVER [SECOND]      مزوّد مثل quad9 أو quad9/tls، أو NextDNS هكذا:
                                   nextdns/https/ID، أو خادم خاص بك: https://…,
                                   tls://…, quic://…, sdns://… أو عنوان IP
          --local DOMAIN           نطاق لا تعرفه إلا شبكتك
      dns test [SERVER]            هل يجيب، وبأي سرعة؟
      dns speed [PROTOCOL]         مقارنة كل المزوّدين
      dns log [on|off]             آخر عمليات البحث. متوقف ما لم تفعّله
      dns pause [MINUTES], dns resume
                                   سؤال الشبكة، من أجل صفحة تسجيل الدخول
      dns flush                    نسيان كل الإجابات
      backup FILE                  حفظ القواعد والقوائم والملفات الشخصية والحدود والإعدادات
      restore FILE [--replace]     إضافة ما فيه، أو وضعه مكان الموجود
                                   باستخدام --replace
      mcp [--changes]              الرد على مساعد ذكاء اصطناعي عبر MCP، بالإدخال والإخراج
                                   القياسيين. يكتفي بالقراءة ما لم يُذكر --changes
      demo                         تقديم بيانات وهمية لتجربة النافذة
      completions bash|zsh|fish    طباعة الإكمال التلقائي للصدفة

    مع كل الأوامر:
      --json                       للبرامج
      --demo                       استخدام بيانات وهمية بدل الخدمة
      --help, --version
cli-see-help = انظر: snitchctl --help
cli-demo =
    تُقدَّم بيانات وهمية على { $path }
    استخدمها عبر متغير البيئة LINUX_SNITCH_SOCKET.

cli-mcp-terminal =
    يشغّل مساعد الذكاء الاصطناعي هذا الأمر ويتحدث معه، فلا شيء يُكتب هنا.
    للإنهاء اضغط Ctrl+D.

cli-unknown = «{ $word }» غير معروف هنا
cli-missing = ينقص شيء: { $what }
cli-needs-value = يحتاج { $option } إلى قيمة
cli-not-a-number = «{ $word }» ليس رقمًا
cli-not-a-name = «{ $word }» ليس اسم خادم
cli-not-a-port = «{ $word }» ليس منفذًا أو نطاق منافذ
cli-one-kind = نوع واحد فقط من الخوادم في كل مرة
cli-alert-over = انتهى هذا التنبيه
cli-no-such-rule = لا توجد قاعدة كهذه
cli-no-such-list = لا توجد قائمة كهذه
cli-no-such-group = لا توجد مجموعة قواعد كهذه

cli-mode = الوضع
cli-profile = الملف الشخصي
cli-network = الشبكة
cli-traffic = حركة البيانات
cli-rules = القواعد
cli-lists = قوائم الحظر
cli-groups = مجموعات القواعد
cli-unconfirmed = غير مؤكدة
cli-problem = مشكلة
cli-none = لا يوجد
cli-active = { $active } من { $count } قيد الاستخدام

cli-app = التطبيق
cli-server = الخادم
cli-port = المنفذ
cli-sent = مُرسَل
cli-received = مُستلَم
cli-last = الأخير
cli-rule = القاعدة
cli-via = { $app } عبر { $via }
cli-allowed = مسموح
cli-denied = محظور
cli-asks = يسأل
cli-new-app = أول اتصال
cli-no-rule = بلا قاعدة
cli-waits = ينتظر الإجابة { $id }
cli-no-alerts = لا شيء ينتظر إجابة.
cli-seconds-left = { $count ->
    [zero] لم يبقَ وقت
    [one] بقيت ثانية
    [two] بقيت ثانيتان
    [few] بقيت { $count } ثوانٍ
   *[other] بقيت { $count } ثانية
}
cli-minutes-left = { $count ->
    [one] بقيت دقيقة
    [two] بقيت دقيقتان
    [few] بقيت { $count } دقائق
   *[other] بقيت { $count } دقيقة
}

cli-on = مفعّلة
cli-action = الإجراء
cli-action-allow = سماح
cli-action-deny = حظر
cli-action-ask = سؤال
cli-what = الاتصالات
cli-origin = المصدر
cli-origin-user = أنت
cli-origin-alert = تنبيه
cli-origin-factory = linux-snitch
cli-origin-system = النظام
cli-any-app = أي تطبيق
cli-any-server = أي خادم
cli-domain = النطاق { $name }
cli-local = الشبكة المحلية
cli-multicast = بث متعدد
cli-broadcast = بث عام
cli-more = { $first } و{ $count } غيرها
cli-in-profile = في الملف الشخصي { $name }
cli-priority = أولوية
cli-until-quit = حتى إغلاقه
cli-until-restart = حتى إعادة التشغيل
cli-saved = حُفظت برقم { $id }.
cli-imported = { $count ->
    [zero] لم تُستورد أي قاعدة.
    [one] استُوردت قاعدة واحدة.
    [two] استُوردت قاعدتان.
    [few] استُوردت { $count } قواعد.
   *[other] استُوردت { $count } قاعدة.
}

cli-tidy-none = لا توجد قاعدة تستدعي الانتباه.
cli-tidy-reason = سبب الاستغناء عنها
cli-tidy-redundant = القاعدة { $id } تقرّر الأمر نفسه
cli-tidy-no-profile = ملفها الشخصي غير موجود
cli-tidy-unused = { $count ->
    [few] لم تُستخدم منذ { $count } أيام، لكنها قد تظل تحميك
   *[other] لم تُستخدم منذ { $count } يومًا، لكنها قد تظل تحميك
}

cli-name = الاسم
cli-size = المدخلات
cli-may-allow = تسمح أيضًا
cli-skipped = غير مستخدمة
cli-updated = آخر تحديث
cli-never = أبدًا

cli-backup-saved = حُفظ: { $content }
cli-backup-restored = استُعيد: { $content }

cli-denied-limit = محظور بحد البيانات { $id }
cli-no-limits = لا توجد حدود بيانات.
cli-no-such-limit = لا يوجد حد كهذا
cli-limit = الحد
cli-used = المستهلَك
cli-state = الحالة
cli-not-a-size = «{ $word }» ليس حجمًا مثل 500MB أو 5GB
cli-not-a-start = «{ $word }» ليس يوم بداية: من 1 إلى 31 للشهر، ومن monday إلى sunday للأسبوع
