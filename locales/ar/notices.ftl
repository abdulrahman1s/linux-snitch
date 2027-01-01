# إشعارات سطح المكتب: قصيرة ولا تنتظر إجابة.
notice-new = اتصل { $app } بالإنترنت لأول مرة
notice-new-about = الخادم: { $server }
notice-joined = { $count ->
    [one] اتصل تطبيق جديد بالإنترنت لأول مرة
    [two] اتصل تطبيقان بالإنترنت لأول مرة
    [few] اتصلت { $count } تطبيقات بالإنترنت لأول مرة
   *[other] اتصل { $count } تطبيقًا بالإنترنت لأول مرة
}
notice-summary = { $count ->
    [one] اتصل تطبيق واحد حتى الآن
    [two] اتصل تطبيقان حتى الآن
    [few] اتصلت { $count } تطبيقات حتى الآن
   *[other] اتصل { $count } تطبيقًا حتى الآن
}
notice-summary-about = من الآن فصاعدًا يصلك إشعار عندما يتصل تطبيق جديد بالإنترنت.
notice-and-more = { $count ->
    [one] { "\u200F" }{ $list } وواحد آخر
    [two] { "\u200F" }{ $list } واثنان آخران
    [few] { "\u200F" }{ $list } و{ $count } تطبيقات أخرى
   *[other] { "\u200F" }{ $list } و{ $count } تطبيقًا آخر
}
notice-block = حظر
notice-show = عرض
notice-blocked = حُظر { $app }
notice-blocked-about = لم يعد بإمكانه الاتصال. يمكنك تغيير ذلك في القواعد.
notice-blocked-partly = حُظر { $app } جزئيًا
notice-blocked-partly-about = ما زالت قواعد أكثر تحديدًا تسمح ببعض اتصالاته.
notice-failed = لم يُحظر { $app }
