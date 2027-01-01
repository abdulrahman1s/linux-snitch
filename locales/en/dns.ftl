# Encrypted DNS: in the window, in snitchctl, and where else it is mentioned.
page-dns = Encrypted DNS
factory-dns = Looks up the names of servers with encryption, for all apps
backup-dns = encrypted DNS

# What does not work. Shown at the top of the window.
problem-dns-stopped = Encrypted DNS is not running. Until it does, names are looked up as before, without encryption.
problem-dns-unreachable = No server for encrypted DNS answers, so names are not found. If this network has a login page, pause encrypted DNS to open it.
problem-dns-bypassed = Another program changed the DNS settings of this computer, so names are not looked up with encryption.
problem-dns-paused = Encrypted DNS is paused. Names are looked up in this network, without encryption.

dns-health-unknown = Not used yet
dns-health-idle = Idle
dns-health-active = Active
dns-health-down = Does not answer

# What turning it on changes in this computer.
dns-manager-resolved = systemd-resolved will ask Linux Snitch instead of the servers of your network. No file in /etc is changed.
dns-manager-resolvconf = resolvconf will write Linux Snitch into /etc/resolv.conf as the only server.
dns-manager-file = /etc/resolv.conf will point to Linux Snitch. The file of now is kept beside it.

# What the provider does not answer. Parts of a list.
dns-filters-nothing = Blocks nothing
dns-filters-malware = Blocks malware
dns-filters-ads = ads and trackers
dns-filters-adult = adult sites
# What the provider says about its records.
dns-keeps-nothing = Says it keeps no records
dns-keeps-anonymous = Says it keeps no addresses of users
dns-keeps-day = Says it deletes its records after about a day
dns-keeps-two-days = Says it keeps your address for up to two days
dns-keeps-yours = Keeps what you choose in your account there
dns-keeps-unclear = Does not say clearly what it keeps

# Several offers of one provider.
dns-variant-unfiltered = unfiltered
dns-variant-security = without malware
dns-variant-family = family
dns-variant-ads = without ads

dns-milliseconds = { $amount } ms
dns-average = Average time
dns-average-about = How long programs waited, answers from memory included
dns-from-memory = From memory
dns-from-memory-about = { $cached } of { $count } lookups needed no server
dns-answered = Answered
dns-reused = Connection reused
dns-last = Last lookup
dns-address = Address
dns-unencrypted = Not encrypted
dns-status = Status
dns-provider = Provider
dns-protocol = Protocol
dns-cold = First lookup
dns-warm = Usually
dns-none-yet = None yet

dns-title = Encrypted DNS
dns-about = Programs look up the address of each server by its name. Your network can read and change that, unless it is encrypted. Then only the provider you choose sees the names.
dns-on = Encrypt lookups
dns-on-question = Turn on encrypted DNS?
dns-on-about = { $change } Turning it off or removing Linux Snitch takes this back.
dns-on-plain = The servers you chose do not use encryption.
dns-turn-on = Turn on
dns-servers = Servers
dns-servers-about = The second one answers while the first does not. If neither answers, names are not found: they are never looked up without encryption instead.
dns-first = First server
dns-second = Second server
dns-none = None
dns-custom = Own server
dns-custom-server = Address, such as https://… or sdns://…
dns-id = ID of your settings at NextDNS
dns-website = What it says about privacy
dns-apply = Apply
dns-revert = Discard
dns-test = Test
dns-test-about = Does it answer, and how fast?
dns-testing = Testing…
dns-test-good = Answers. First lookup { $cold }, then usually { $warm }.
dns-test-bad = Does not answer: { $problem }

dns-speed = Speed
dns-speed-test = Speed test
dns-speed-test-about = Asks each provider for example.com a few times and compares them
dns-speed-start = Start
dns-speed-stop = Stop
dns-speed-progress = { $done } of { $count } tested
dns-speed-use = Use
dns-speed-used = In use
dns-speed-failed = No answer

dns-network = Names in this network
dns-network-about = Names of devices in your network, and those a VPN announces, are looked up there, without encryption.
dns-local = More domains of your network, such as corp.example
dns-network-servers = Servers of the network
dns-pause = Open a login page
dns-pause-about = Hotels and trains often need this. For five minutes, names are looked up in the network, without encryption.
dns-pause-start = Pause
dns-pause-end = Continue
dns-pause-until = Paused until { $time }

dns-log = Log
dns-log-about = To find out why something is not found. It lists the sites you visit, so it is only in memory, and turns itself off after an hour.
dns-log-show = Show log
dns-log-empty = No lookups yet
dns-log-off = The log is off
dns-log-time = Time
dns-log-request = Request
dns-log-name = Name
dns-log-from = Answered by
dns-log-duration = Duration
dns-log-result = Result
dns-log-message = Message
dns-log-cache = Memory
dns-log-local = This computer
dns-log-network = Network
dns-flush = Forget answers
dns-flushed = All answers were forgotten.
dns-copy = Copy

# Only in snitchctl.
dns-cli-off = off
dns-cli-on = on
dns-cli-waits = on, but not running
dns-cli-off-about = Turn it on with: snitchctl dns on
dns-cli-change = Would change
dns-cli-turned-on = Encrypted DNS is on. It can take a few seconds.
dns-cli-turned-off = Encrypted DNS is off. What was changed is as before.
dns-cli-chosen = Chosen: { $servers }
dns-cli-logs = Logs
dns-cli-filters = Filters
dns-cli-not-a-protocol = “{ $word }” is not a protocol. These are: { $protocols }
dns-cli-log-on = The log is on for an hour. See: snitchctl dns log
