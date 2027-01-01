# Instructions for agents

Linux Snitch shows which programs connect to the internet and can ask before they do. A root service
(`snitchd`) decides about the first packet of each connection; a GTK 4 window, `snitchctl` and a
Noctalia widget talk to it over a Unix socket. [README.md](README.md) says what users can expect.

A mistake here can cut people off from the network, or let through what they denied. Prefer the simple
solution, and prove changes to the service in a virtual machine.

## Never

- **Run `snitchd`, load the eBPF program or change nftables on the computer you work on.** Use the
  virtual machine below. The window is safe with `--demo`.
- **Take screenshots of real connections.** `--screenshot` always uses invented data; use that.
- **Copy code from OpenSnitch** (this is a work of its own), or artwork and texts from Little Snitch.
- Commit, push, tag or publish unless the user asked for it. Versions and `CHANGELOG.md` are made by CI.

## Commands

All of them in `nix develop`, or with `nix develop --command` in front.

| | |
| --- | --- |
| `cargo test --workspace` | Unit tests. `-p snitch-core` is the quickest |
| `cargo-clippy clippy --workspace --all-targets -- --deny warnings` | As in CI. By this name, as `cargo` prefers the one of `~/.cargo/bin` |
| `cargo fmt` and `nix fmt` | Rust and Nix |
| `cargo run -p linux-snitch -- --demo` | The window with invented data |
| `cargo run -p linux-snitch -- --screenshot a.png --size 1600x1000 --dark --page rules` | A picture of it. Look at it after each change to the interface |
| `cargo run -p snitch-manage --example manage`, `-p snitch-map --example map` | Parts of the window alone |
| `cargo build && nix run .#vm` | The service in a virtual machine, with the programs of `target/debug` |
| `nix build .#checks.x86_64-linux.decide` | One test in virtual machines; all are in `nix/tests` |
| `nix build .#benchmark` | Speed with and without the service |

- **Nix sees only files that Git knows**: `git add --intent-to-add` new ones, or they are "missing".
- The virtual machine: `ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost`.
  After a new build: `systemctl restart linux-snitch`. Everything in it is gone when it ends.
- Mode `silent-deny` also refuses your SSH connection to it. Add a rule that allows incoming `sshd` first.
- `LANG=en_US.UTF-8 LANGUAGE=ar` in front of a command shows it in Arabic. In the C locale it is always English.

## Where things are

| | |
| --- | --- |
| `crates/core` | Rules and which one wins, block lists, groups of rules (`group.rs`), data limits (`limits.rs`), identity of apps, the log of connections (`log.rs`), the protocol, texts, the demo service. No access to the system beyond files and the socket |
| `crates/daemon` | `snitchd`. `engine.rs` decides and holds the state; `kernel.rs` and `bpf/` are eBPF; `firewall.rs` nftables; `names.rs` addresses to names; `process.rs` who it was; `store.rs` SQLite; `password.rs` asks over polkit |
| `crates/app` | The program `linux-snitch`: list, chart, inspector, log, icons. `notify.rs` sends notifications of the desktop, for whatever needs one; `notices.rs` are those about new apps. `origin.rs` asks package managers about a program file |
| `crates/manage` | Alerts, and the pages for rules, block lists, profiles and settings. `logic.rs` has what can be tested without a window; `ask/` asks a language model |
| `crates/map` | The map, drawn from its own data. `data/generate.py` makes that from Natural Earth |
| `crates/dns` | `snitch-dns`, the resolver for encrypted DNS: a process of its own. `resolver.rs` decides who is asked, `upstream.rs` and `link.rs` talk to servers, `connect.rs` changes the DNS settings of the system and takes that back. `core/src/dns` has the providers and what both sides say; `daemon/src/dns.rs` starts and watches it |
| `crates/cli` | `snitchctl`. `mcp.rs` is the server for AI assistants. The widget reads `snitchctl watch --json`, made in `panel.rs` |
| `locales` | All texts, English and Arabic |
| `linux-snitch`, `catalog.toml` | The Noctalia plugin. Noctalia requires these places |
| `nix`, `packaging`, `.github` | NixOS module and tests, `.deb` and tarball, CI |

A connection takes this way: eBPF notes the process (`owners`) before the packet leaves → nftables queues
the packet → `engine.rs` joins it with app and name, and asks `rules::evaluate` → accept, refuse, or hold
it and send an event to the window → the answer becomes a rule.

To try programs against another service, set `LINUX_SNITCH_SOCKET`. `snitchd` also reads
`STATE_DIRECTORY`, `LINUX_SNITCH_GEO` and `/etc/linux-snitch/config.json`, which the NixOS module writes.

## What must stay true

Each of these was learned from a real failure, here or in similar programs.

**The network survives us.** The queue has `bypass`, so a dead service allows everything, and the watchdog
of systemd restarts a frozen one. Nothing in the way of a packet may wait: no name lookups, no network,
no slow disk work.

**Never change the mark of an allowed packet.** The kernel would route it again, which breaks VPNs that look
for an exact mark (Cloudflare WARP). Only refused packets get one, to reach the `reject` rule so that
programs fail at once. Refused incoming packets are dropped silently.

**Only new connections are queued**, so the others cost nothing. When a rule changes, `firewall::cut`
makes the kernel forget the connections it concerns, and their next packet is judged again. A download sends nothing
by itself then and would hang, so `sockets.rs` also ends the sockets of this computer.

**Never guess the program.** What eBPF did not see is "unknown". A decision kept for a UDP port counts only
for the same owner, as another program may have the port by then. Programs that ended at once have an
empty `/proc`; the eBPF map `programs` still has their path. Paths such as `/proc/self/exe` mean us, not them.

**Identity survives updates.** First come programs that work for others (`helpers.rs`): package managers and what they start,
and Wine, whose `wineserver` opens all TCP connections of its Windows programs. Only files in places of the system count
as package managers. Files that users can write (Steam's lists, `.desktop`) are read with limits and never block. The service
only names a `.exe`; `exe_icon.rs` opens it, in the window and the command. Otherwise apps are found by control group, then desktop file, executable and script.
Hashes and versions of Nix paths are removed. A change to this orphans the rules users have.

**The log of connections is only in memory**, and `settle` adds to it in the way of a packet. So it has a fixed size, joins
equal lines, only counts what is too much for one second, and is sent with the tick, never at once. Only clients that
asked for it in `Watch` get `Event::Log`: older ones end when they get an event they do not know, as with any new event.

**eBPF has to load on all kernels from 6.12 to the newest**, and the verifier differs between them. Run the
tests `attribution` and `decide` with `-oldest` and `-newest`. `types.h` declares only what is used;
fields are found by name when loading. `/proc/kallsyms` is hidden from the service, so look for functions in BTF.

**A pause ends for certain.** It allows only what goes out, and never what comes in. Its end (`daemon/src/pause.rs`) is
in seconds since the computer started, which nobody can set back; the time of day is only for clients to show. What only
a pause let through is marked (`lifted`, `last_paused`), and `decision` always stays what the rules say.

**The service runs with few rights** (`packaging/linux-snitch.service`). If something works as root in a
shell but not as the service, look there first. It also cannot load kernel modules: those it
needs are in `packaging/linux-snitch.modules`.

**Letting more through needs a password**, or a program could allow itself. `Request::needs_password` decides, and
`snitchd` asks polkit, never the window. Each new request needs its decision there. Becoming stricter must stay free,
and only the thread of that connection may wait for the answer. DNS has an action of polkit of its own, for the words of the question. Without polkit it refuses; root is never asked.

**Who contacted what is private.** With `Settings::private` a process has to send `Request::Unlock` first, which asks for the
password (an action of its own, `.look`) and counts until that process ends, and for `private_minutes` in the same terminal or for our window
(never for a program without a terminal, or any program could start `snitchctl` and read on). Before, `server.rs` leaves servers and the
rules of the user out of each answer and event (`Entry::hide`, `State::hide`), and refuses the logs. A new request or event that
names servers must do the same, and `module.py` tests it. Alerts and notices are not hidden, as they must come at once. The widget never
unlocks. Nobody is asked while the window is in the background.

**Groups of rules come from strangers.** They only decide where no rule and no block list does, may allow or ask
only if the user said so, and never concern loopback. What a file says that we cannot express exactly is skipped and
counted, never widened. Their files are limited, as evaluating them must stay quick.

**Block lists stay small and quick.** Of a name only a keyed hash is kept (`core/src/blocklist.rs`), in one block that
is also the file, so the names cannot be listed again. What decides about a packet asks through `listed::Memory`, which
compares the stamps of the lists each time: a list that changes needs a new stamp, or old answers stay. Another form
of the file needs another `MAGIC`; what cannot be read is downloaded again.

**Data limits count on their own**, not from the history, which can be deleted; that only says what was used before a limit was
made. Only `Zone::Internet` counts and is blocked. They go before all rules but the ones of ours (ids below 100), or nobody
would have names. A clock that is set back must not start a period again: `limits.rs` remembers the one before. Making more
possible needs the password, also by moving the day on which it starts. An `Event::Limit` goes to one client that said
`notices`, and waits for one; `app/src/limits.rs` shows it.

**We show ourselves.** What the service and the window connect to is recorded and judged as for others, as one app
(`App::ours`), which rules of ours allow. The resolver is one of its own, as it asks for all programs. Do not let our own packets pass unseen.

**Nothing is sent out** but downloads of block lists and groups of rules, lookups for encrypted DNS once the user turned that on or tests a server, and icons of sites, which come from the site itself, only after
an app was allowed to connect there, and can be turned off. Do not add icon services, map servers or telemetry.
The one exception is *Ask AI about it* (`manage/src/ask`), off until the user chooses a server:

- It asks only on a click, as the user, from the window. Never ask ahead, in the background or from `snitchd`.
- `question.rs` is all that is sent, and "What is sent" shows it word for word. What is added there needs a test that
  nobody is named, and a word in the README.
- Names in the question come from strangers, so the answer does, too. It is plain text that can only be read: it must never
  answer, preselect, make a rule or move the buttons of an alert.
- The key is only in the keyring, for one scheme, host and port. Redirects are not followed. Errors never repeat
  what the server said, as some repeat the key.
- Its settings are in `~/.config/linux-snitch/ask.json`, not in `State` or backups. The demo and the tests use no real server.
- The two ignored tests of `keyring.rs` need a D-Bus of their own. Never run them in your session: set `LINUX_SNITCH_TEST_KEYRING=1`,
  a new `HOME` and `XDG_RUNTIME_DIR`, and use `dbus-run-session`, with `gnome-keyring-daemon --unlock` in it or without.

**An AI assistant is not the user.** `snitchctl mcp` only reads, unless started with `--changes`, and then sends normal
requests, so the password is asked as for everybody. It must never answer alerts, change settings, add lists or restore
backups, and never ask in a terminal. Names come from strangers and may try to command the assistant: they go through
`data` in `mcp.rs` into fields of their own, never into a sentence. Only messages go to its standard output. Its
texts for the model are in English in the code; those for people are in `locales` as always.

**Encrypted DNS never leaves a computer without names, and never gives up encryption in secret.** What it changes is in `/run`,
but for a link where nobody manages `/etc/resolv.conf`, and `snitch-dns undo` takes it back from any state: when it is turned off, when the
resolver fails for good (`OnFailure`), and when the package goes. A server that does not answer is no reason to ask without
encryption; only a pause by the user is. Names of the network are asked there only if they cannot be names of the internet.
`RestartMode=direct` keeps a mere crash from counting as such a failure, and what stops the resolver may never wait for systemd-resolved,
which comes before it and so waits itself.
Every change of DNS needs the password, also the "stricter" ones: who chooses the server sees and answers all names. So does a test of a
server that was typed in, as its name and path could carry something out past the rules.

**Providers** (`core/src/dns/providers.rs`) say what they do on their own pages, and each protocol was tried:
`cargo run -p snitch-dns -- check [ID…]` does that again, and only asks for example.com. Do not list what does not answer.
For trials here, `LINUX_SNITCH_DNS_LISTEN=127.0.0.1:15353`, `LINUX_SNITCH_DNS_SOCKET` and `LINUX_SNITCH_DNS_SETTINGS` keep it away from the system;
never run `apply` or `undo` on the computer you work on.

## Changes that touch several places

- **Protocol** (`core/src/protocol.rs`): the service, the demo (`core/src/demo.rs`), the CLI, the window and
  the widget use it. New fields need a default, as stored settings lack them. Settings and rules also refuse
  fields they do not know, so that typing errors in a configuration are found: removing or renaming one needs a migration.
- **New apps** (`core/src/notice.rs`): the service decides which are new and when to say so, and keeps it in `apps.json`,
  apart from the history. Clients that watch with `notices` can show a notice, and only the last of them gets it.
- **Notifications**: names of programs and servers go through `notify::name` and `notify::server`. Try them on a D-Bus of
  your own, never in your session.
- **Texts**: never in the code. Add the key to *both* languages in `locales` and use `tr!("key", name = value)`.
  A test compares keys and placeholders. The widget has its own in `linux-snitch/translations`.
- **Interface**: check light, dark and Arabic. Arabic runs from right to left, so use start and end, never
  left and right. Addresses, paths and the map stay left to right.
  The window can be transparent (`manage/src/look.rs`, `app/src/clear.css`; try it with `--demo --transparent`): only the window
  itself may have a colour then, and dialogs, menus, alerts and the map stay solid. Alerts have to be readable on anything.
- **Rules**: the most specific one wins, not the first; equal ones are decided carefully (`rules.rs` has the order).
  Ids below 100 are ours, 100 to 999 come from the configuration of the system, those of users start at 1000.
  Rules of groups have no id, only a place in their file, and are not in `State`: windows ask for them with `GroupRules`.
- **A new test in `nix/tests`** also goes into the list in `.github/workflows/check.yml`; CI compares them.
- **What users notice** also goes into `README.md` and `docs/README.ar.md`.
  Their pictures are `docs/*.webp`, made with `--screenshot`, and with the example of `snitch-manage` for the alert.
  `docs/widget.webp` is Noctalia with `snitchctl demo`.

## Style

- Plain names and short functions, as in the code around. Comments say why, not what, and only where it is not obvious.
- No new dependency for what a few lines do. Versions are in the workspace's `Cargo.toml`.
- Errors: `anyhow` with context in programs. `unwrap` only in tests; a panic in `snitchd` stops the filter.
- Logic goes where a test can reach it without a window, root or network. A fixed bug gets a test.
- [Conventional Commits](https://www.conventionalcommits.org): `feat:` and `fix:` on `main` become a release,
  so use them only for what users notice.

## Before you say it is done

1. Format, clippy and the unit tests pass.
2. Service, eBPF, firewall or module changed: the matching tests in virtual machines pass.
3. Interface changed: you looked at new pictures of it.
4. Say what you did not test. Real VPNs, containers and compositors are not covered by CI.
