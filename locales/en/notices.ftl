# Notifications of the desktop. They are short, and no answer is needed.
notice-new = { $app } connected to the internet for the first time
notice-new-about = Server: { $server }
notice-joined = { $count ->
    [one] { $count } app connected to the internet for the first time
   *[other] { $count } apps connected to the internet for the first time
}
# After the first day. Each app was new until then.
notice-summary = { $count ->
    [one] { $count } app connected so far
   *[other] { $count } apps connected so far
}
notice-summary-about = From now on you hear about it when a new app connects to the internet.
notice-and-more = { $list } and { $count } more
notice-block = Block
notice-show = Show
notice-blocked = { $app } is blocked
notice-blocked-about = It cannot connect any more. You can change that in the rules.
notice-blocked-partly = { $app } is blocked in part
notice-blocked-partly-about = More specific rules still allow some of its connections.
notice-failed = { $app } is not blocked
