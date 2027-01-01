# الخريطة
map = خريطة الاتصالات حول العالم
map-description = { $count ->
    [zero] لا توجد اتصالات
    [one] اتصالات بمكان واحد
    [two] اتصالات بمكانين
    [few] اتصالات بـ { $count } أماكن
    [many] اتصالات بـ { $count } مكانًا
   *[other] اتصالات بـ { $count } مكان
}
map-zoom-in = تكبير
map-zoom-out = تصغير
map-connections = { $count ->
    [zero] لا توجد اتصالات
    [one] اتصال واحد
    [two] اتصالان
    [few] { $count } اتصالات
    [many] { $count } اتصالًا
   *[other] { $count } اتصال
}
map-more = { $count ->
    [zero] ولا أماكن أخرى
    [one] ومكان آخر
    [two] ومكانان آخران
    [few] و{ $count } أماكن أخرى
    [many] و{ $count } مكانًا آخر
   *[other] و{ $count } مكان آخر
}
map-denied = حُظر بعضها
