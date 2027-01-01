# Data limits. Each text is one sentence or less, and $period is day, week or month.
backup-limits = { $count ->
    [one] { $count } data limit
   *[other] { $count } data limits
}
problem-limit-needed = The system needs this app to be online at all, so a limit can warn about it, but not block it.
limit-all = All apps together
limit-amount = { $period ->
    [day] { $amount } a day
    [week] { $amount } a week
   *[month] { $amount } a month
}
limit-used = { $period ->
    [day] { $used } of { $amount } today
    [week] { $used } of { $amount } this week
   *[month] { $used } of { $amount } this month
}
limit-off = Turned off
limit-warns = Warns
limit-reached = Reached
limit-blocks = Blocks when it is reached
limit-blocks-now = Reached: no internet
limit-lifted = Reached, but allowed until it starts again
limit-again-minutes = { $count ->
    [one] Starts again in { $count } minute
   *[other] Starts again in { $count } minutes
}
limit-again-hours = { $count ->
    [one] Starts again in { $count } hour
   *[other] Starts again in { $count } hours
}
limit-again-days = { $count ->
    [one] Starts again in { $count } day
   *[other] Starts again in { $count } days
}
limit-notice-full = { $app } has reached its data limit
limit-notice-full-all = Your data limit is reached
limit-notice-early = { $app } has used { $percent }% of its data
limit-notice-early-all = { $percent }% of your data is used
limit-notice-blocked = { $period ->
    [day] No internet until the end of the day.
    [week] No internet until the week starts again.
   *[month] No internet until the month starts again.
}
limit-notice-goes-on = { $period ->
    [day] Nothing is blocked. You are told again tomorrow at the earliest.
    [week] Nothing is blocked. You are told again next week at the earliest.
   *[month] Nothing is blocked. You are told again next month at the earliest.
}
limit-notice-will-block = { $period ->
    [day] At 100% it is blocked for the rest of the day.
    [week] At 100% it is blocked for the rest of the week.
   *[month] At 100% it is blocked for the rest of the month.
}
limit-notice-will-warn = { $period ->
    [day] You are told once more when it is all used today.
    [week] You are told once more when it is all used this week.
   *[month] You are told once more when it is all used this month.
}
limit-about = Only traffic with the internet counts, not the local network. Your provider may count differently.

# The window
limits-title = Data limits
limits-add = Add a data limit
limits-new = New data limit
limits-edit = Edit data limit
limits-enabled = This limit counts
limits-more = More for this limit
limits-change = Edit…
limits-lift = Allow until it starts again
limits-unlift = Block again
limits-deleted = The data limit for { $app } was deleted
limits-app = App
limits-amount = Amount
limits-unit = Unit
limits-megabytes = MB
limits-gigabytes = GB
limits-terabytes = TB
limits-period = In each
limits-day = Day
limits-week = Week
limits-month = Month
limits-start-week = The week starts on
limits-start-month = The plan starts again on day
limits-start-month-about = In months without this day, on the last one
limits-monday = Monday
limits-tuesday = Tuesday
limits-wednesday = Wednesday
limits-thursday = Thursday
limits-friday = Friday
limits-saturday = Saturday
limits-sunday = Sunday
limits-action = When it is reached
limits-warn = Warn me
limits-block = Block the internet
limits-action-about = You are told at 80 % and at 100 %. What the system itself needs, such as names of servers and the time, always works.
limits-section = Data limit
limits-set = Set a data limit…
limits-decides = Denied by a data limit: { $limit }
limit-of = { $app }: { $used }
limit-state = { $state } · { $again }
