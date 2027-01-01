# Alerts, rules, block lists, profiles and settings.

manage-allow = Allow
manage-deny = Deny
manage-ask = Ask
manage-add = Add
manage-save = Save
manage-cancel = Cancel
manage-delete = Delete
manage-undo = Undo
# Between the items of a list. A space follows.
manage-comma = ,
manage-and-more = { $list } and { $count } more
manage-failed = That did not work: { $problem }

manage-any-app = Any app
manage-server-any = Any server
manage-server-local = Local network
manage-server-multicast = Groups in the local network (multicast)
manage-server-broadcast = Everyone in the local network (broadcast)
manage-server-domains = { $list } with subdomains
manage-kind-domains = Domains
manage-kind-hosts = Host names
manage-kind-addresses = IP addresses
manage-outgoing = Outgoing
manage-incoming = Incoming
manage-port = Port { $port }
manage-protocol-other = Other protocols
manage-by-user = User { $user }
manage-in-profile = In profile { $profile }

manage-until-quit = Until the program quits
manage-until-restart = Until the computer restarts
manage-expired = Expired
manage-minutes-left = { $count ->
    [one] { $count } minute left
   *[other] { $count } minutes left
}
manage-hours-left = { $count ->
    [one] { $count } hour left
   *[other] { $count } hours left
}
manage-days-left = { $count ->
    [one] { $count } day left
   *[other] { $count } days left
}

manage-sort-name = By server
manage-sort-created = Newest first
manage-sort-used = Last used first

manage-error-no-server = Enter at least one server.
manage-error-name = “{ $text }” is not a name of a server. A name looks like example.com.
manage-error-address-not-name = “{ $text }” is an IP address. Choose “IP addresses” as the kind of server.
manage-error-address = “{ $text }” is not an IP address or range. Examples: 10.0.0.1, 10.0.0.0/8 or 10.0.0.1-10.0.0.9.
manage-error-port = “{ $text }” is not a port. Enter a number from 1 to 65535, or a range such as 8000-8100.
manage-error-no-ports = Only TCP and UDP have ports. Leave the port empty, or choose another protocol.
manage-error-user = There is no user “{ $text }” on this computer.

# Alerts
alert-title = Connection alert
alert-question = { $app } wants to connect to { $server }
alert-question-incoming = { $server } wants to connect to { $app } on this computer
alert-via = started in { $app }
alert-choice-domain = { $domain } and everything below it
alert-choice-host = Only { $host }
alert-choice-address = Only the address { $address }
alert-this-port = Only { $port }
alert-duration = How long
alert-profile = Only in { $profile }
alert-details = Details
alert-address = IP address
alert-place = Place
alert-program = Program file
alert-process-id = Process ID
alert-started-in = Started in
alert-before = Previous question
alert-next = Next question
alert-minimize = Decide later
alert-position = { $number } of { $count }
alert-waiting = { $count ->
    [one] { $count } connection is waiting
   *[other] { $count } connections are waiting
}
alert-allowed-in = { $count ->
    [one] Allowed in { $count } second without an answer
   *[other] Allowed in { $count } seconds without an answer
}
alert-denied-in = { $count ->
    [one] Denied in { $count } second without an answer
   *[other] Denied in { $count } seconds without an answer
}

duration-once = Only this time
duration-quit = Until the program quits
duration-hour = For one hour
duration-day = For one day
duration-week = For one week
duration-restart = Until the computer restarts
duration-forever = Forever

# The list of rules
rules-search = Search rules
rules-sort = Order of the rules
rules-add = New rule
rules-only = Only { $app } · show all
rules-none = No rules yet
rules-none-about = Answer an alert, use the switches in the list of connections, or add a rule here.
rules-not-found = No rule matches
rules-enabled = Rule is active
rules-more = More
rules-edit = Edit…
rules-copy = Duplicate…
rules-delete = Delete
rules-deleted = Rule for { $app } deleted
rules-badge-factory = Built in
rules-badge-factory-about = The system needs this connection. The rule can be switched off, but not changed.
rules-badge-system = System
rules-badge-system-about = Comes from the configuration of this computer and can only be changed there.
rules-badge-priority = Priority
rules-badge-priority-about = Goes before all rules without priority.

# Rules that could go
tidy-title = Tidy up rules
tidy-needless = { $count ->
    [one] { $count } rule is not needed
   *[other] { $count } rules are not needed
}
tidy-unused = { $count ->
    [one] { $count } rule was not used for a long time
   *[other] { $count } rules were not used for a long time
}
tidy-needless-title = Not needed
tidy-needless-about = Without these rules, everything is decided as it is now.
tidy-unused-title = Not used for a long time
tidy-unused-about = Not in the last { $count } days. They may still protect you, so look at each one.
tidy-redundant = Another rule decides the same: { $rule }
tidy-no-profile = Never counts, because its profile does not exist.
tidy-never-used = Never used
tidy-last-used = { $count ->
    [one] Last used { $count } day ago
   *[other] Last used { $count } days ago
}
tidy-more = { $count ->
    [one] And { $count } more
   *[other] And { $count } more
}
tidy-remove = Remove
tidy-remove-all = Remove all
tidy-removed = { $count ->
    [one] { $count } rule removed
   *[other] { $count } rules removed
}
tidy-stopped = { $count ->
    [one] Stopped after { $count } rule was removed: { $problem }
   *[other] Stopped after { $count } rules were removed: { $problem }
}

editor-new = New rule
editor-edit = Edit rule
editor-action = Action
editor-app = App
editor-process = Program file
editor-any-process = Any of this app
editor-connections = Connections
editor-direction = Direction
editor-both-directions = Both directions
editor-server = Server
editor-domains = Domains, such as example.com
editor-hosts = Host names, such as www.example.com
editor-addresses = Addresses, such as 10.0.0.0/8
editor-protocol = Protocol
editor-any-protocol = Any protocol
editor-ports = Port or range (empty: any)
editor-user = User
editor-validity = Validity
editor-time = How long
editor-profile = Profile
editor-all-profiles = In all profiles
editor-priority = Priority
editor-priority-about = Decides before more specific rules. Rarely needed.
editor-enabled-about = An inactive rule does nothing.
editor-notes = Notes
editor-error-twice = Another rule is already about exactly these connections ({ $action }). Change that one instead.

# Block lists
lists-title = Block lists
lists-about = What is on a list is denied to all apps. A rule of yours for the same domain goes before it.
lists-none = No lists yet
lists-add = Add list…
lists-add-about = A text file with one domain, IP address or range per line, or in the form of /etc/hosts.
lists-add-this = Add { $name }
lists-topic-ads = Suggestions: ads and tracking
lists-topic-malware = Suggestions: malware
lists-topic-fraud = Suggestions: fraud
lists-suggested-about = Maintained by others. Each list added makes it more likely that something you want is blocked as well.
lists-enabled = List is active
lists-url = Address (https)
lists-name = Name (optional)
lists-names = Names in the list mean
lists-names-about = Lists in the form of /etc/hosts always mean only the host.
lists-interval = Update
lists-update = Update now
lists-delete = Remove list
lists-deleted = { $name } removed

list-names-domains = The domain and everything below it
list-names-hosts = Only the host itself
list-hourly = Every hour
list-daily = Every day
list-weekly = Every week
list-never = Never
list-size = { $count ->
    [one] { $count } entry
   *[other] { $count } entries
}
list-not-loaded = not loaded yet
list-updated = updated { $when }
list-problem = The last update failed: { $problem }
list-error-url = Enter an address that starts with https://.
list-error-twice = This list is already there: { $name }.
list-about-ads-careful = Ads and tracking. Avoids breaking pages
list-about-ads = Ads, tracking and telemetry
list-about-ads-malware = Ads and malware
list-about-threats = Malware, fraud and phishing. Very large
list-about-mining = Pages that mine cryptocurrency
list-about-hijacked = Networks run by criminals
list-about-ads-small = Well known ad servers. Small, and kept by hand
list-about-ads-careful-large = Ads and tracking. Large, but avoids breaking pages
list-about-ads-apps = Ads and tracking, also in apps. Seldom updated
list-about-malware = Sites that spread malware, from URLhaus. Passed on by malware-filter
list-about-fraud = Fake shops, phishing and subscription traps. Mostly Polish

# Groups of rules
groups-title = Groups of rules
groups-about = Kept up to date by others. Your own rules and block lists always go first.
groups-add = Subscribe to rules…
groups-add-about = A file with rules for Little Snitch (.lsrules), or what “snitchctl rules export” wrote. Whoever keeps it can change it at any time.
groups-enabled = Group is active
groups-delete = Unsubscribe
groups-may-allow = May also allow
groups-may-allow-about = Otherwise only its rules that deny count. Turn this on only if you trust who keeps it.
groups-ignored = Ignored
groups-more = { $count ->
    [one] { $count } more rule. The search finds it.
   *[other] { $count } more rules. The search finds them.
}
group-size = { $count ->
    [0] No rules
    [one] { $count } rule
   *[other] { $count } rules
}
group-ignored = { $count ->
    [one] { $count } rule that would allow or ask is ignored
   *[other] { $count } rules that would allow or ask are ignored
}
group-skipped = { $count ->
    [one] { $count } rule cannot be used here: { $reasons }
   *[other] { $count } rules cannot be used here: { $reasons }
}

# Profiles
profiles-title = Profiles
profiles-about = Rules can belong to a profile, and then only count while it is active. Rules without one always count.
profiles-add = Add profile…
profiles-no-profile = No profile
profiles-no-profile-about = Only the rules without a profile count
profiles-activate = Switch to this profile
profiles-name = Name
profiles-mode = Mode
profiles-usual-mode = As in the settings
profiles-rules = { $count ->
    [0] No rules
    [one] { $count } rule
   *[other] { $count } rules
}
profiles-network = Switch to it in { $name }
profiles-network-now = This computer is there now
profiles-delete = Delete profile
profiles-delete-question = Delete { $name }?
profiles-delete-about = { $count ->
    [0] No rules belong to it.
    [one] The { $count } rule that belongs to it is deleted as well.
   *[other] The { $count } rules that belong to it are deleted as well.
}
profile-error-empty = Enter a name.
profile-error-taken = There is already a profile { $name }.

# Settings
settings-mode = Connections without a rule
settings-mode-about = What happens if neither a rule nor a block list is about a connection.
settings-mode-alert = Ask each time. The connection waits for the answer
settings-mode-silent-allow = Allow, and list it as unconfirmed
settings-mode-silent-deny = Deny, and list it as unconfirmed
settings-mode-of-profile = The profile { $profile } is active, so the mode is now: { $mode }.
settings-alerts = Alerts
settings-seconds = Seconds to answer
settings-seconds-about = Programs often give up after a minute or two
settings-default = Without an answer
settings-incoming = Ask about incoming connections
settings-incoming-about = If off, those without a rule are allowed
settings-new-apps = Tell me about new apps
settings-new-apps-about = A small notification on their first connection, unless you are asked
settings-confirm = Ask for the password
settings-confirm-about = So that other programs cannot change this for you
settings-confirm-never = Never
settings-confirm-changes = To allow more
settings-confirm-always = Also for alerts

settings-history = History
settings-days = Days to keep
settings-days-about = Older connections and traffic are removed
settings-look = Appearance
settings-transparent = Transparent background
settings-transparent-about = Shows the desktop behind this window. Easier to read if your desktop blurs it. Alerts stay as they are.
settings-home = Place of this computer
settings-home-about = Where the lines on the map start. By default a rough guess from the time zone.
settings-home-by-hand = Set by hand
settings-latitude = Latitude (north is positive)
settings-longitude = Longitude (east is positive)
settings-error-degrees = Enter a number from -{ $limit } to { $limit }.
settings-icons = Icons of sites
settings-icons-about = Gets them from the sites themselves, and only from those that were allowed. No other service learns about it.
settings-private = Keep the history private
settings-private-about = Each program needs your password to see which servers were contacted. Without this, any program you run could read it.
settings-private-minutes = Ask again after
settings-private-minutes-about = Minutes in which the password is not asked again in the same terminal, or when you open this window again. 0 asks each time.

backup-title = Backup
backup-about = Rules, block lists, profiles and settings in one file. It tells which apps you use and which servers they contact, so keep it private. The history is not in it.
backup-save = Save a backup…
backup-save-about = Only you can read the file
backup-saved = Backup saved: { $content }
backup-restore = Restore…
backup-restore-about = Shows what is in a backup before anything changes
backup-question = Restore this backup?
backup-from = From { $date }
backup-restore-now = Restore
backup-add = Add to what is there
backup-add-about = Everything you have now stays as it is, also the settings
backup-replace = Replace what is there
backup-replace-about = What you have of these is removed first. Rules that end with a program or a restart stay
backup-restored = Backup restored
backup-not-local = Choose a folder on this computer.

# Asking a language model about a connection
ask-button = Ask AI about it
ask-send = Send it
ask-again = Ask again
ask-retry = Try again
ask-sent = What is sent
ask-asks = Asks { $server }
ask-asks-here = Asks this computer
ask-asking = Asking…
ask-answered = The AI answered
ask-by-ai = Answers are written by AI and can be wrong.
ask-from-before = The answer is from { $time }.
ask-what = What it probably is
ask-deny = If you deny it
ask-assessment = Assessment
ask-notice = This goes to { $server }, now and each time you ask about a connection. Your name, the name of this computer and addresses in your network are left out. Exactly this is sent:

ask-title = Questions to AI
ask-about = Adds a button to alerts and to the details of a connection. It asks a language model what the connection is for, only when you press it, and only at the server you choose.
ask-on = Ask AI about connections
ask-on-about = Works with a model on this computer, or with an online service
ask-server = Server
ask-server-other = Other
ask-server-here = { $name } (this computer)
ask-address = Address
ask-key = API key, if the server needs one
ask-key-saved = API key (saved in the keyring)
ask-key-memory = API key (only until Linux Snitch is closed)
ask-key-remove = Remove the key
ask-no-keyring = The key could not be saved in a keyring, so Linux Snitch forgets it when it is closed.
ask-model = Model
ask-model-choose = Choose
ask-no-models = The server has no models yet.
ask-try = Try it
ask-try-about = Asks about a made-up connection
ask-try-button = Ask
ask-works = It works. The answer: { $answer }

ask-error-address = That is not an address of a server. One looks like https://example.com/v1.
ask-error-http = Without https others could read the questions and the key. It is only possible for this computer and the local network.
ask-error-key-form = That cannot be a key. A key has only Latin letters, digits and signs, without spaces.
ask-error-key-stays = The key could not be removed from the keyring.
ask-error-no-model = Choose a model first.
ask-error-not-running = Nothing answers on this computer. Is the program with the model running?
ask-error-unreachable = { $server } cannot be reached. Is the address right, and are you online?
ask-error-certificate = The connection to { $server } is not secure: its certificate is not valid.
ask-error-slow = The answer took too long. A smaller model may be quicker.
ask-error-key = The server does not accept the API key. Check it in the settings.
ask-error-model = The server does not know this model. Choose another one in the settings.
ask-error-model-name = The server does not know the model { $model }.
ask-error-credit = Too many questions, or no credit left. Try again later, or look at your account there.
ask-error-elsewhere = The server sends us to another address, which could be anyone’s. Enter the right address in the settings.
ask-error-page = The server has nothing at this address. Addresses often end in /v1.
ask-error-refused = The server refused the question (error { $code }).
ask-error-broken = The server has a problem (error { $code }). Try again later.
ask-error-large = The answer was much too long.
ask-error-unreadable = The answer could not be read. Another model may do better.
ask-error-locked = The key is in the keyring, which is still locked. Try again and unlock it.

# Invented, for the demo.
ask-demo-what = { $server } probably belongs to the makers of { $app }, or to a service they use. Apps like this one often look there for updates and fetch their settings.
ask-demo-deny = { $app } should still start and work. It may no longer hear about updates, and some of its online features may stop.
ask-demo-assessment = This is usual for an app of this kind, and nothing about it looks odd.
