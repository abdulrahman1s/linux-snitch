# The main window.
search = Search
connections = Connections
sent = sent
received = received
today = Today
yesterday = Yesterday
summary = Summary
statistics = Statistics
server = Server
program = Program
rules = Rules
cancel = Cancel
list-comma = ,{" "}

# The buttons at the top
page-map = Map
page-log = Connection Log
page-rules = Rules
page-lists = Block lists
page-profiles = Profiles
page-settings = Settings
toggle-inspector = Show or hide the inspector
mode = Connections without a rule
profile = Profile
no-profile = No profile
mode-is = Mode: { $mode }
mode-and-profile = Mode: { $mode }. Profile: { $profile }

# The search
filter-incoming = Only incoming connections
filter-denied = Only denied connections
filter-time = Time of the last connection
since-always = All connections
since-now = From now on
since-hour = Last hour
since-today = Today
since-week = Last 7 days
scope-names = Name
scope-program = Program
scope-server = Server
scope-address = Address
scope-service = Port
scope-country = Country
scope-city = City
search-clear = Clear the search
search-hints = Suggestions for the search
token-scope = What to compare it with
token-remove = Remove
only-unconfirmed = Unconfirmed
only-places = Place on the map
nothing-fits = No connections fit the search.
no-connections = No connections yet. They appear here as soon as a program makes one.

# The list
open-group = Open
close-group = Close
incoming-only = Incoming connections
via = Started in { $app }
switch-allow = Allow { $name }
switch-deny = Deny { $name }
switch-remove = Remove this rule
traffic-now = { $up } sent, { $down } received
sort = Order
sort-activity = Last activity
sort-name = Name
sort-total = Traffic
sort-sent = Sent
sort-received = Received
group = Group by
group-app = Program
group-domain = Domain
group-country = Country
group-no-country = Local network and unknown
switch-not-here = There are no rules for countries. Open it to choose a domain.
menu-rule = New Rule…
menu-show-rules = Show Rules
menu-copy = Copy
menu-forget = Remove from List…
forget-title = { $count ->
    [one] Remove { $count } connection?
   *[other] Remove { $count } connections?
}
forget-text = Their history and traffic are deleted. Rules stay, and a connection appears again when it is used.
forget-do = Remove

# The log
log-all = Show all connections
log-counts = { $connections } to { $domains }
count-connections = { $count ->
    [one] { $count } connection
   *[other] { $count } connections
}
log-newer = { $count ->
    [one] { $count } new line
   *[other] { $count } new lines
}
log-empty = Nothing yet. Every new connection gets a line here. The log is not saved, so it begins anew with the service.
log-allowed = Allowed: { $app } to { $server } at { $time }
log-denied = Denied: { $app } to { $server } at { $time }
log-incoming-allowed = Allowed: { $server } to { $app } at { $time }
log-incoming-denied = Denied: { $server } to { $app } at { $time }

# The chart
chart-label = Traffic over time: { $up } sent, { $down } received
chart-bar =
    { $time }
    { $up } sent, { $down } received
zoom-in = Shorter time
zoom-out = Longer time
earlier = Earlier
later = Later
now = Now
last-seconds = Last { $count } seconds
last-minutes = Last { $count } minutes
last-hours = Last { $count } hours
last-days = Last { $count } days

# The panel on the right
summary-counts = { $programs }, { $domains }
count-programs = { $count ->
    [one] { $count } program
   *[other] { $count } programs
}
count-domains = { $count ->
    [one] { $count } domain
   *[other] { $count } domains
}
count-servers = { $count ->
    [one] { $count } server
   *[other] { $count } servers
}
count-chosen = { $count } selected
count-denied = { $count } denied
count-unconfirmed = { $count } unconfirmed
count-incoming = { $count } incoming
count-times = { $count ->
    [one] once
   *[other] { $count } times
}
times-and-last = { $times }, { $last }
top-programs = Top Programs
top-domains = Top Domains
top-countries = Top Countries
down-and-up = { $down } down, { $up } up
amount-or-rate = Switch between amount and speed
back-to-summary = Back to the summary
fact-last = Last active
fact-first = First seen
fact-allowed = Allowed
fact-denied = Denied
fact-names = Names
fact-addresses = Addresses
fact-services = Ports
fact-places = Places
fact-file = File
fact-via = Started in
fact-user = User
fact-process = Process
fact-id = ID
and-more = and { $count } more
first-and-more = { $first } and { $count } more
any-server = Any server
no-server = No server
local-network = Local network
many-at-once = Broadcast and multicast
server-port = { $server }, port { $port }
no-rules = No rule is about this, so the mode decides: { $mode }.
all-rules = Show All Rules
rule-every-app = { $server }, for all programs
rules-of-list = { $name } (block list)
rules-of-group = { $name } (group of rules)

# Without the service
offline-missing = The Service Is Not Running
offline-missing-text = Linux Snitch shows what the service snitchd sees. Start it with “systemctl start linux-snitch”. This window connects by itself.
offline-forbidden = No Permission
offline-forbidden-text = Only members of the group linux-snitch may see and change connections. If you just installed it, restart the computer. Otherwise add your user to the group first.
offline-version = The Service Has Another Version
offline-version-text = Linux Snitch was updated, but the service still runs as it was. Restart it with “systemctl restart linux-snitch”.

locked = Which servers were contacted is private
locked-about = Enter your password to see it. This keeps other programs from reading what you use the internet for. Questions about new connections appear without it.
locked-show = Show connections

# The command line
option-unknown = unknown option { $option } (see --help)
option-value = { $option } needs a value
option-size = the size is written as 1180x680
option-group = --group needs app, domain or country
option-page = the pages are { $pages }
usage =
    Shows which programs connect to the internet, and asks before they do

    Usage: linux-snitch [options]

    --app NAME         open the window with this app
    --page PAGE        map, log, rules, lists, profiles or settings
    --search WORDS     look for these; commas between them
    --group BY         app, domain or country at the top of the list
    --background       no window, only alerts
    --dark, --light    instead of the style of the desktop
    --demo             invented connections, without the service
    --transparent      with --demo: see the desktop behind it
    --screenshot FILE  save a picture of the demo as PNG, and end
    --size WxH         size of the window
    --version          show the version

# Where a program is from
origin = Origin
origin-searching = Asking the package manager …
origin-nobody = The file belongs to no installed package. That is normal for programs that you downloaded or built yourself.
origin-nix = Nix package
origin-debian = Debian package
origin-rpm = RPM package
origin-arch = Arch package
origin-flatpak = Flatpak
origin-snap = Snap
origin-steam = Steam
origin-appimage = AppImage
origin-built-here = built on this computer
origin-same = Unchanged since it was installed
origin-changed = The file was changed since it was installed
fact-source = Kind
fact-package = Package
fact-from = From
fact-signed = Signed by
