# حدود البيانات
backup-limits = { $count ->
    [one] حد بيانات واحد
    [two] حدّا بيانات
    [few] { "\u200F" }{ $count } حدود بيانات
   *[other] { "\u200F" }{ $count } حد بيانات
}
problem-limit-needed = لا يعمل الاتصال بالإنترنت أصلًا من دون هذا التطبيق، لذا يمكن للحد أن يحذّرك بشأنه لا أن يحظره.
limit-all = كل التطبيقات معًا
limit-amount = { $period ->
    [day] { $amount } في اليوم
    [week] { $amount } في الأسبوع
   *[month] { $amount } في الشهر
}
limit-used = { $period ->
    [day] { $used } من { $amount } اليوم
    [week] { $used } من { $amount } هذا الأسبوع
   *[month] { $used } من { $amount } هذا الشهر
}
limit-off = متوقف
limit-warns = للتحذير فقط
limit-reached = بلغ الحد
limit-blocks = يُحظر عند بلوغ الحد
limit-blocks-now = بلغ الحد: بلا إنترنت
limit-lifted = بلغ الحد، لكنه مسموح حتى بداية الفترة التالية
limit-again-minutes = { $count ->
    [one] يبدأ العدّ من جديد بعد دقيقة
    [two] يبدأ العدّ من جديد بعد دقيقتين
    [few] يبدأ العدّ من جديد بعد { $count } دقائق
   *[other] يبدأ العدّ من جديد بعد { $count } دقيقة
}
limit-again-hours = { $count ->
    [one] يبدأ العدّ من جديد بعد ساعة
    [two] يبدأ العدّ من جديد بعد ساعتين
    [few] يبدأ العدّ من جديد بعد { $count } ساعات
   *[other] يبدأ العدّ من جديد بعد { $count } ساعة
}
limit-again-days = { $count ->
    [one] يبدأ العدّ من جديد بعد يوم
    [two] يبدأ العدّ من جديد بعد يومين
    [few] يبدأ العدّ من جديد بعد { $count } أيام
   *[other] يبدأ العدّ من جديد بعد { $count } يومًا
}
limit-notice-full = بلغ { $app } حدّه من البيانات
limit-notice-full-all = بلغتَ حدّك من البيانات
limit-notice-early = استهلك { $app } ‏{ $percent }% من بياناته
limit-notice-early-all = استهلكتَ { $percent }% من بياناتك
limit-notice-blocked = { $period ->
    [day] لا إنترنت حتى نهاية اليوم.
    [week] لا إنترنت حتى بداية الأسبوع التالي.
   *[month] لا إنترنت حتى بداية الشهر التالي.
}
limit-notice-goes-on = { $period ->
    [day] لم يُحظر شيء. لن يصلك تحذير آخر قبل الغد.
    [week] لم يُحظر شيء. لن يصلك تحذير آخر قبل الأسبوع التالي.
   *[month] لم يُحظر شيء. لن يصلك تحذير آخر قبل الشهر التالي.
}
limit-notice-will-block = { $period ->
    [day] عند 100% يُحظر لبقية اليوم.
    [week] عند 100% يُحظر لبقية الأسبوع.
   *[month] عند 100% يُحظر لبقية الشهر.
}
limit-notice-will-warn = { $period ->
    [day] سيصلك تحذير أخير إذا استُهلكت كلها اليوم.
    [week] سيصلك تحذير أخير إذا استُهلكت كلها هذا الأسبوع.
   *[month] سيصلك تحذير أخير إذا استُهلكت كلها هذا الشهر.
}
limit-about = تُحسب البيانات من الإنترنت وإليه، دون الشبكة المحلية. وقد يحسبها مزوّد الخدمة بطريقة مختلفة.

# النافذة
limits-title = حدود البيانات
limits-add = إضافة حد للبيانات
limits-new = حد بيانات جديد
limits-edit = تعديل حد البيانات
limits-enabled = هذا الحد مفعّل
limits-more = المزيد لهذا الحد
limits-change = تعديل…
limits-lift = السماح حتى بداية الفترة التالية
limits-unlift = الحظر من جديد
limits-deleted = حُذف حد البيانات: { $app }
limits-app = التطبيق
limits-amount = المقدار
limits-unit = الوحدة
limits-megabytes = ميغابايت
limits-gigabytes = غيغابايت
limits-terabytes = تيرابايت
limits-period = في كل
limits-day = يوم
limits-week = أسبوع
limits-month = شهر
limits-start-week = يبدأ الأسبوع يوم
limits-start-month = تتجدد الباقة في اليوم
limits-start-month-about = وفي الأشهر التي ليس فيها هذا اليوم، في آخر يوم منها
limits-monday = الاثنين
limits-tuesday = الثلاثاء
limits-wednesday = الأربعاء
limits-thursday = الخميس
limits-friday = الجمعة
limits-saturday = السبت
limits-sunday = الأحد
limits-action = عند بلوغ الحد
limits-warn = تحذيري
limits-block = حظر الإنترنت
limits-action-about = يصلك إشعار عند 80% وعند 100%. ويبقى ما يحتاجه النظام نفسه يعمل دائمًا، مثل أسماء الخوادم والوقت.
limits-section = حد البيانات
limits-set = تحديد حد للبيانات…
limits-decides = محظور بحد البيانات: { $limit }
limit-of = { $app }: { $used }
limit-state = { $state } · { $again }
