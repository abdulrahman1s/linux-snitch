pause = السماح بكل الاتصالات الصادرة
pause-for = { $count ->
    [60] لمدة ساعة
    [one] لمدة دقيقة
    [two] لمدة دقيقتين
    [few] لمدة { $count } دقائق
   *[other] لمدة { $count } دقيقة
}
pause-resume = استئناف الآن

pause-title = إيقاف مؤقت لمدة { $left }
pause-about = كل الاتصالات الصادرة مسموحة. أما الواردة فتُعامَل كالمعتاد.
pause-tooltip = إيقاف مؤقت لمدة { $left }. { $mode }
pause-rules = إيقاف مؤقت: الاتصالات الصادرة مسموحة مهما كانت القواعد.
pause-fact = سُمح به أثناء إيقاف مؤقت

cli-paused = إيقاف مؤقت
cli-paused-for = { $left }، وكل الاتصالات الصادرة مسموحة
cli-pause-started = كل الاتصالات الصادرة مسموحة لمدة { $left }. أما الواردة فتُعامَل كالمعتاد.
cli-pause-wrong = مدة الإيقاف المؤقت من دقيقة إلى { $most } دقيقة
cli-allowed-by-pause = مسموح أثناء إيقاف مؤقت
cli-rule-and-pause = { $rule }، سُمح به أثناء إيقاف مؤقت
