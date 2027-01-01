unit-b = B
unit-kb = KB
unit-mb = MB
unit-gb = GB
unit-tb = TB
unit-pb = PB
per-second = { $amount }/s

ago-now = just now
ago-seconds = { $count ->
    [one] { $count } second ago
   *[other] { $count } seconds ago
}
ago-minutes = { $count ->
    [one] { $count } minute ago
   *[other] { $count } minutes ago
}
ago-hours = { $count ->
    [one] { $count } hour ago
   *[other] { $count } hours ago
}
ago-days = { $count ->
    [one] yesterday
   *[other] { $count } days ago
}

mode-alert = Alert
mode-silent-allow = Silent: allow
mode-silent-deny = Silent: deny

app-unknown = Unknown process
app-kernel = Linux kernel

# What does not work. Shown at the top of the window.
problem-ebpf = Programs cannot be recognized: this kernel did not accept the eBPF program.
problem-queue = Connections cannot be held or denied: the netfilter queue is not available.
problem-names = The names that systemd-resolved looks up are not available.
problem-password-refused = The password was not entered, so nothing was changed.
problem-password-nowhere = This needs your password, but nothing here can ask for it. Use sudo with snitchctl.
problem-password-missing = This needs your password, but polkit is not installed or does not work.
problem-locked = Which servers your apps connected to is only shown after you enter your password.
server-hidden = hidden server

# Why there are rules that nobody made.
factory-kernel = The kernel itself, such as WireGuard
factory-icmp = Ping and messages about the network
factory-multicast = Finds devices in the local network
factory-broadcast = Finds devices in the local network
factory-names = Looks up the names of servers for all apps
factory-network = Connects to networks
factory-time = Sets the clock
factory-self = Block lists and icons of sites

# What is in a backup, and why one cannot be read. Parts of a list, so in lower case.
backup-rules = { $count ->
    [0] no rules
    [one] { $count } rule
   *[other] { $count } rules
}
backup-lists = { $count ->
    [0] no block lists
    [one] { $count } block list
   *[other] { $count } block lists
}
backup-groups = { $count ->
    [one] { $count } group of rules
   *[other] { $count } groups of rules
}
backup-profiles = { $count ->
    [0] no profiles
    [one] { $count } profile
   *[other] { $count } profiles
}
backup-settings = settings
backup-empty = nothing
backup-other = This is not a backup of Linux Snitch.
backup-newer = This backup is from a newer version of Linux Snitch. Update Linux Snitch to restore it.
backup-broken = The file is damaged or was changed by hand: { $problem }
backup-too-large = This is too much for a backup.

# Why a rule of a group is not used
skip-program = { $count } about Mac programs
skip-kind = { $count } about something not told apart here
skip-priority = { $count } with priority
skip-elsewhere = { $count } about a user, profile or time of another computer
skip-loopback = { $count } about this computer itself
skip-unknown = { $count } not understood

# The log of connections, in the window and the command
log-left-out = and { $count } more at once
log-too-old = The service is older than this program and keeps no log yet. Restart it with “systemctl restart linux-snitch”.
