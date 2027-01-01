# Allowing everything that goes out for a while. In the menu of the mode:
pause = Allow everything that goes out
pause-for = { $count ->
    [60] For an hour
   *[other] For { $count } minutes
}
pause-resume = Resume Now

# While it runs. The time is written as 9:05.
pause-title = Paused for { $left }
pause-about = Everything that goes out is allowed. What comes in is decided as always.
pause-tooltip = Paused for { $left }. { $mode }
pause-rules = Paused: what goes out is allowed, whatever the rules say.
pause-fact = Allowed by a pause

cli-paused = Paused
cli-paused-for = { $left }, everything that goes out is allowed
cli-pause-started = Everything that goes out is allowed for { $left }. What comes in is decided as always.
cli-pause-wrong = a pause takes from 1 to { $most } minutes
cli-allowed-by-pause = allowed by a pause
cli-rule-and-pause = { $rule }, allowed by a pause
