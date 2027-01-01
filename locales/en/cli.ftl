# The command snitchctl. Names of commands and options stay as they are.
cli-help =
    snitchctl shows and changes what linux-snitch does.

    Usage: snitchctl COMMAND [OPTIONS]

      status                       Mode, profile, traffic and problems
      connections [TEXT]           All connections, or those of an app or server
      log                          One line for each of the last connections, with its time:
          --follow                 go on with new ones
          --denied, --app NAME
      watch [--alerts]             Connections as they are made, and apps that are new.
                                   With --json a line for each second, for panels
      alerts                       What waits for an answer
      answer ALERT allow|deny      Answer it, for the domain and forever, or:
          --host | --domain | --any, --this-port
          --for once|quit|restart|hour|forever
      mode [alert|silent-allow|silent-deny]
                                   What happens to connections without a rule
      pause [MINUTES]              Allow everything that goes out for a while: 10, or up to
                                   1440. What comes in is decided as always
      resume                       End that now
      profile [NAME|none]          Show the profiles, or switch to one
      rules [list]
      rules check                  Those that could go, and why. Changes nothing
      rules add allow|deny|ask     Add a rule:
          --app ID, --process PATH, --in, --out
          --domain NAME, --host NAME, --address RANGE, --local
          --port FROM-TO, --protocol tcp|udp|icmp
          --profile NAME, --priority, --note TEXT
      rules enable|disable|delete ID
      rules export, rules import FILE
      lists [list]
      lists add NAME URL           Add a block list: --hosts, --hours NUMBER
      lists enable|disable|delete|update ID
      groups [list]
      groups add NAME URL          Subscribe to a file with rules, which only deny:
          --hours NUMBER, --may-allow
      groups show ID               Its rules, and what could not be used
      groups enable|disable|delete|update ID
      groups may-allow|only-deny ID
      limits [list]                Data limits, and what was used of them
      limits add warn|block SIZE day|week|month
                                   Warn, or end the internet, at a size such as 5GB:
          --app ID, --start DAY    (1 to 31, or monday to sunday)
      limits enable|disable|delete ID
      limits allow|block ID        Allow more until the period ends, or not any more
      dns [status]                 Encrypted DNS: servers, speed and how they do
      dns on, dns off              Changes the DNS settings of this computer, and back
      dns providers                Those that are known, and what they say about themselves
      dns set SERVER [SECOND]      A provider, such as quad9 or quad9/tls, NextDNS with
                                   nextdns/https/ID, or an own one: https://…, tls://…,
                                   quic://…, sdns://… or an IP address
          --local DOMAIN           A domain that only your network knows
      dns test [SERVER]            Does it answer, and how fast?
      dns speed [PROTOCOL]         Compare all providers
      dns log [on|off]             The last lookups. Off unless you turn it on
      dns pause [MINUTES], dns resume
                                   Ask the network, for its login page
      dns flush                    Forget all answers
      backup FILE                  Save rules, lists, profiles, limits and settings
      restore FILE [--replace]     Add what is in it, or with --replace
                                   put it in place of what is there
      mcp [--changes]              Answer an AI assistant over MCP, on standard input and
                                   output. It can only look, unless --changes is given
      demo                         Serve invented data, to try the window
      completions bash|zsh|fish    Print completions for a shell

    Everywhere:
      --json                       For programs
      --demo                       Use invented data instead of the service
      --help, --version
cli-see-help = See: snitchctl --help
cli-demo =
    Invented data is served on { $path }
    Use it with the environment variable LINUX_SNITCH_SOCKET.

cli-mcp-terminal =
    An AI assistant starts this command and talks to it; there is nothing to type here.
    Ctrl+D ends it.

cli-unknown = “{ $word }” is not known here
cli-missing = something is missing: { $what }
cli-needs-value = { $option } needs a value
cli-not-a-number = “{ $word }” is not a number
cli-not-a-name = “{ $word }” is not the name of a server
cli-not-a-port = “{ $word }” is not a port or range of ports
cli-one-kind = only one kind of server at a time
cli-alert-over = this alert is over
cli-no-such-rule = there is no such rule
cli-no-such-list = there is no such list
cli-no-such-group = there is no such group of rules

cli-mode = Mode
cli-profile = Profile
cli-network = Network
cli-traffic = Traffic
cli-rules = Rules
cli-lists = Block lists
cli-groups = Groups of rules
cli-unconfirmed = Unconfirmed
cli-problem = Problem
cli-none = none
cli-active = { $active } of { $count } in use

cli-app = App
cli-server = Server
cli-port = Port
cli-sent = Sent
cli-received = Received
cli-last = Last
cli-rule = Rule
cli-via = { $app } via { $via }
cli-allowed = allowed
cli-denied = denied
cli-asks = asks
cli-new-app = first connection
cli-no-rule = no rule
cli-waits = waits for answer { $id }
cli-no-alerts = Nothing waits for an answer.
cli-seconds-left = { $count ->
    [one] { $count } second left
   *[other] { $count } seconds left
}
cli-minutes-left = { $count ->
    [one] { $count } minute left
   *[other] { $count } minutes left
}

cli-on = On
cli-action = Action
cli-action-allow = allow
cli-action-deny = deny
cli-action-ask = ask
cli-what = Connections
cli-origin = From
cli-origin-user = you
cli-origin-alert = alert
cli-origin-factory = linux-snitch
cli-origin-system = system
cli-any-app = any app
cli-any-server = any server
cli-domain = domain { $name }
cli-local = local network
cli-multicast = multicast
cli-broadcast = broadcast
cli-more = { $first } and { $count } more
cli-in-profile = in profile { $name }
cli-priority = priority
cli-until-quit = until it quits
cli-until-restart = until restart
cli-saved = Saved as { $id }.
cli-imported = { $count ->
    [one] { $count } rule imported.
   *[other] { $count } rules imported.
}

cli-tidy-none = No rule stands out.
cli-tidy-reason = Why it could go
cli-tidy-redundant = rule { $id } decides the same
cli-tidy-no-profile = its profile does not exist
cli-tidy-unused = not used for { $count } days, but may still protect

cli-name = Name
cli-size = Entries
cli-may-allow = May allow
cli-skipped = Not used
cli-updated = Updated
cli-never = never

cli-backup-saved = Saved: { $content }
cli-backup-restored = Restored: { $content }

cli-denied-limit = denied by data limit { $id }
cli-no-limits = There are no data limits.
cli-no-such-limit = there is no such limit
cli-limit = Limit
cli-used = Used
cli-state = State
cli-not-a-size = “{ $word }” is not a size, such as 500MB or 5GB
cli-not-a-start = “{ $word }” is not a day to start on: 1 to 31 for a month, monday to sunday for a week
