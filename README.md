<div align="center">

<img src="crates/app/data/io.github.abdulrahman1s.LinuxSnitch.svg" width="96" alt="">

# Linux Snitch

**See which apps connect to the internet, and decide which ones may.**

English · [العربية](docs/README.ar.md)

[Install](#install) · [First steps](#first-steps) · [Questions](#questions)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.webp">
  <img src="docs/screenshot.webp" alt="The window: apps with their traffic on the left, a map of their connections in the middle, a summary on the right">
</picture>

<sub>The data in the pictures is invented.</sub>

</div>

Your apps talk to servers all day, and you rarely get to know. Linux Snitch shows each connection as it
happens: which app, to whom, where in the world, and how much. If you don't like one, switch it off.

It is a native app in the style of [Little Snitch](https://www.obdev.at/products/littlesnitch/) for the Mac,
free and open source.

## What it does

- **Shows everything**: each app, its servers and its traffic, as a list, a chart and a map, for up to a year.
  Sort the list by program, domain or country.
- **Finds it**: type part of a program, server, country, city, address or port, and choose from what fits. Several
  choices together narrow it down.
- **Keeps a log**: one line for each connection as it happens, with the time, and whether it was allowed or denied. It is
  only in memory, and gone after a restart.
- **Asks you**, if you want: a new connection waits until you allow or deny it.
- **Knows Linux**: apt, dnf, pacman, Nix and others are one app each, also when they use `curl`. Windows programs in Wine
  and games in Steam have their own names and icons, and so do apps from Flatpak and Snap.
- **Explains** what many programs and servers are for, and what stops working without them.
- **Says where a program is from**: which package its file belongs to, who made or signed that, and whether the file was
  changed since. It asks Nix, dpkg, rpm, pacman, Flatpak or Snap.
- **Asks an AI for you**, if you set one up: a button explains a connection in plain words. It works with a model on
  your own computer or with an online service, and only when you press it.
- **Tells you about new apps**: a small notification when one connects for the first time, with a button to block it.
  On the first day, when all are new, it only counts them.
- **Remembers**: answer once, for now or forever. You can change each rule later, see which ones apply to a connection,
  and which are not needed.
- **Blocks ads and trackers** for all apps with block lists, which update themselves. Some well known ones
  for ads, malware and fraud are one click away.
- **Subscribes to rules of others**, such as `.lsrules` files for Little Snitch. They only deny, unless you
  allow more, and your own rules always go first.
- **Saves data**: it warns you, or ends the internet for an app, after for example 5 GB in a day, a week or a month.
- **Encrypts DNS**, if you want: your network no longer sees or changes which names your apps look up. Choose from
  Quad9, Cloudflare, Google, AdGuard and others, or use your own server.
- **Knows where you are**: other rules at home than in a café, switched by the network.
- **Pauses**: allow everything that goes out for a few minutes, such as for an installer or the login of a hotel Wi-Fi.
  Then it protects you again by itself.
- **Stays out of the way**: it blocks nothing until you tell it to.

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/alert-dark.webp">
  <img src="docs/alert.webp" width="480" alt="A question: Firefox wants to connect to www.example.com. Allow or deny, for this server, its domain or everything">
</picture>
</div>

## Try it without installing

With [Nix](https://nixos.org), this opens the window with invented data. It changes nothing on your computer:

```console
$ nix run github:abdulrahman1s/linux-snitch -- --demo
```

## Install

It needs Linux with systemd, on an Intel, AMD or ARM computer.

### Ubuntu and Debian

Ubuntu 24.04, Debian 13, or newer.

1. Download the `.deb` for your computer from the [releases](https://github.com/abdulrahman1s/linux-snitch/releases/latest).
2. Install it, and allow yourself to use it:

   ```console
   $ sudo apt install ./linux-snitch-*.deb
   $ sudo usermod -aG linux-snitch $USER
   ```

3. Restart the computer, then open **Linux Snitch** from your apps.

<details>
<summary>Show places on the map</summary>

The map needs a free database that says where addresses are. Download the *MMDB* file from
[DB-IP](https://db-ip.com/db/download/ip-to-city-lite), then:

```console
$ gunzip dbip-city-lite-*.mmdb.gz
$ sudo cp dbip-city-lite-*.mmdb /var/lib/linux-snitch/geo.mmdb
$ sudo systemctl restart linux-snitch
```

</details>

### NixOS

Add the flake, here for a computer called `my-pc`:

```nix
{
  inputs.linux-snitch = {
    url = "github:abdulrahman1s/linux-snitch";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, linux-snitch, ... }: {
    nixosConfigurations.my-pc = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux"; # or "aarch64-linux"
      modules = [ linux-snitch.nixosModules.default ./configuration.nix ];
    };
  };
}
```

Then turn it on, with your user name, and restart the computer after the rebuild:

```nix
services.linux-snitch = {
  enable = true;
  users = [ "alice" ];
};
```

The database for the map is included.

<details>
<summary>Rules in the configuration</summary>

The window shows these, but cannot change them. All options are in [nix/module.nix](nix/module.nix).

```nix
services.linux-snitch.rules = [
  { action = "allow"; app = "service:nginx"; direction = "in"; ports = 443; }
  { action = "deny"; remote.domains = [ "tracker.example" ]; }
];
```

</details>

<details>
<summary>Encrypted DNS in the configuration</summary>

These servers count until you choose others in the window, which needs no rebuild. It works with and without
systemd-resolved or NetworkManager, so there is nothing else to set.

```nix
services.linux-snitch.dns = {
  enable = true;
  servers = [
    { provider = "quad9"; protocol = "https"; }
    { provider = "adguard"; protocol = "quic"; } # answers while the first does not
    # Or an own one: { server = "tls://dns.example.org"; }
  ];
};
```

</details>

### Other systems

Unpack the `.tar.gz` from the [releases](https://github.com/abdulrahman1s/linux-snitch/releases/latest) and run
`sudo ./install.sh`. It needs glibc 2.39, GTK 4.14, libadwaita 1.5, nftables, conntrack-tools and polkit, or newer.
`sudo ./install.sh --remove` takes it away again.

## First steps

1. **Just watch for a day or two.** At first everything is allowed and recorded. Open an app in the list to see
   its servers.
2. **Switch off what you don't want**, with the ✕ and ✓ next to each app, domain or server.
3. **Turn on questions** when you are ready: click the shield at the top and choose *Alert*. There will be many on the
   first day, and fewer each day after.

If a question stays without an answer for a minute, the connection is allowed and marked as
*unconfirmed*, so you can decide later. Both can be changed in the settings.

> [!WARNING]
> The mode *Silent: deny* refuses everything without a rule, **also SSH to this computer**. If you reach it over the
> network, first run `snitchctl rules add allow --in --port 22`.

## Encrypted DNS

Before an app connects to `example.com`, it asks a DNS server for the address. Usually that is the one of your network,
and everyone on the way can read along. Turn on *Encrypted DNS* (the shield with a lock), and a small service of its own
asks the provider you choose, over HTTPS, HTTP/3, TLS, QUIC or DNSCrypt. It is off until you do that.

```console
$ snitchctl dns speed            # which provider is the fastest here?
$ snitchctl dns set quad9 cloudflare/tls
$ snitchctl dns set tls://dns.example.org    # or your own server
$ snitchctl dns on
$ snitchctl dns                  # how it does
```

- **Nothing else to set up.** It works with systemd-resolved, resolvconf, NetworkManager or only `/etc/resolv.conf`. The window
  says what would change, and turning it off or removing Linux Snitch takes that back.
- **Never secretly unencrypted.** If the first server does not answer, the second one does. If neither does, names are not
  found, and Linux Snitch tells you. Only if its own service cannot run at all are names looked up as before; it tells you that, too.
- **Login pages** of hotels and trains need the DNS of their network: *Open a login page* uses it for five minutes.
- **Names at home** (`printer.local`, `nas.lan`), those of a VPN such as Tailscale, and domains you add are still asked in
  that network, without encryption.
- **Not covered**: apps with their own encrypted DNS, such as some browsers, and Docker containers, which often use other servers.

## In the terminal, and in your bar

`snitchctl` does all of this too:

```console
$ snitchctl connections firefox
App         Server                  Port     Sent     Received  Last           Rule
Firefox  →  www.bbc.co.uk           443/TCP  126 MB   5.59 GB   just now       allowed
Firefox  →  pixel.tracker.example   443/TCP  0 B      0 B       just now       denied
$ snitchctl log --follow --denied
2027-01-01 08:38:04  denied   Firefox → pixel.tracker.example 443/TCP  ×3
$ snitchctl rules add deny --domain tracker.example
$ snitchctl limits add warn 100GB month --start 15
$ snitchctl mode alert
$ snitchctl pause 10
Everything that goes out is allowed for 10:00. What comes in is decided as always.
```

`snitchctl --help` shows the rest. For [Noctalia](https://noctalia.dev) there is a widget: the traffic in your bar,
in the style and colours you like, and a panel where you answer questions, switch the mode and see what was denied. [How to add it](linux-snitch/README.md).

<div align="center">
<img src="docs/widget.webp" width="320" alt="The panel: mode and profile, a chart of the last five minutes, the busiest apps, and what was denied">
</div>

## Ask an AI assistant about your connections

*What did my computer connect to in the last hour? Why is this app blocked? Which rules can go?* An assistant that
speaks [MCP](https://modelcontextprotocol.io) can look it up. In Claude Code:

```console
$ claude mcp add linux-snitch -- snitchctl mcp
```

Most others want this in their configuration:

```json
{
  "mcpServers": {
    "linux-snitch": { "command": "snitchctl", "args": ["mcp"] }
  }
}
```

What the assistant reads is sent to its provider, **including which apps and servers you use**. Without an assistant, none
of this happens. To try it with invented data first, add `--demo` after `mcp`.

Your password is asked once each time the assistant starts, as it reads which servers were contacted.
It can only look. With `snitchctl mcp --changes` it can also add, switch and delete rules, and switch the mode, profiles and
lists. Your password is still needed to let more through, unless you turned that off; once you typed it, you may not be
asked again for a few minutes. Denying needs none. It has no way to answer a question for you or to change the settings.
That is about this connection only: an assistant that may run commands on your computer can do what you can.

## Questions

**Does it send anything about me?** No. What it sees stays on your computer, unless you
[connect an AI assistant](#ask-an-ai-assistant-about-your-connections) to it. It makes two kinds of connections itself: it
downloads the block lists and groups of rules you chose, and fetches the icon of a website from that website, only after an app was
allowed to connect there. They are in the list as *Linux Snitch*, like those of every other program. You can turn the icons off in the settings.
If you turn on encrypted DNS, the provider you choose sees the names your apps look up, instead of your network.

There is one exception, which is off until you turn it on: *Ask AI about it*. Each time you press that button, the server
you chose gets the name and program file of that app, the server it connects to, its country, port and protocol, and our own
explanation. Your user name, the name of your computer and addresses in your network are left out as far as we can recognize them,
and *What is sent* shows the exact text. With a model on your own computer, nothing leaves it.

**How do I ask an AI?** Turn on *Ask AI about connections* in the settings and choose a server: a program with a model on your
computer, such as [Ollama](https://ollama.com), or an online service for which you have an API key. The key is kept in the
keyring of your desktop, and answers on your computer for 30 days. The answers can be wrong, and they never decide anything: only you allow or deny.

**Does it make the internet slower?** You should not notice it. Only the start of a connection is checked: in
virtual machines, connections and downloads were as fast as without it, also with 16 at a time. It used 33 MB of memory,
and encrypted DNS 12 MB more if you turn it on.

**What if it crashes?** Then everything is allowed, and the service starts again. If it hangs, new connections wait for
about 10 seconds until it is restarted.

**Can other programs read where I was?** Not without your password. Which servers were contacted tells a lot about you, so
each program has to ask for it once before it learns them: the window when you open it, `snitchctl`, an assistant when it
starts. After that you are not asked again for 15 minutes in the same terminal, or if you open the window again; the settings
can make that longer, or ask each time. The file with the history belongs to the system, and no program of yours can open it. It is not encrypted by us: turn on
encryption of the disk against somebody who takes your computer. The names of your apps, how much they use, and questions about new
connections are shown without the password, so that the widget and alerts work. Your browser keeps a history of its own, which
we cannot protect. *Keep the history private* in the settings turns this off.

**Can I see my desktop behind the window?** Yes: *Transparent background* under *Appearance* in the settings. It is easiest to read
if your desktop blurs what is behind windows, as niri, Hyprland and KDE can. On NixOS, `services.linux-snitch.transparent = true` turns it
on for everybody who has not chosen otherwise.

**Why does it ask for my password?** So that a program cannot quietly allow itself. You need it to let more through:
to allow something, delete a block, pause, change the mode to a looser one, or change anything about DNS. Denying needs none, and neither does answering a
question, unless you choose *Also for alerts* under *Ask for the password* in the settings.

**How do data limits count?** What an app, or all of them together, sent to and received from the internet, from the day on
which your plan starts again. Your local network does not count and goes on, and so does what the system needs, such as
names of servers and the time. You are told at 80 % and at 100 %. Your provider may count differently: trust its
numbers, and leave some room. With a VPN a limit for all apps can count twice, once for the app and once for the VPN.
A limit that blocks also stops what comes in from the internet, such as SSH.

**Can I keep my rules, or take them to another computer?** Yes: *Save a backup…* in the settings, or `snitchctl backup FILE`,
writes your rules, block lists, data limits, profiles, DNS and settings into one file. *Restore…* adds them to what is there, or replaces it.
The file tells which apps you use, so keep it private.

**Does it protect me from viruses?** No. It is for privacy, not a wall against an attacker: a program that runs
as you could still answer a question in your place, or send data through an app you allowed.

**Why do I see an address instead of a name?** The names come from the lookups (DNS) of your apps. A browser that
encrypts them shows only addresses at first. And as many sites share an address, a name can sometimes be that of
another site.

**Why does it say only “Wine”?** Windows programs connect through a process that they share. If several of them run in
the same Wine folder, nobody can tell which one it was, and Linux Snitch does not guess.

**What about Docker and virtual machines?** A container is shown as one app, a virtual machine by its network. What containers
exchange with your local network is neither shown nor held.

**Does it work with my desktop?** It should on any. On GNOME, questions are normal windows that others can cover, as GNOME
lacks what keeps them on top.

**Is there a version for Windows or macOS?** No, it is built on parts that only Linux has. For the Mac there is Little Snitch itself.

**How does it compare to others?** [OpenSnitch](https://github.com/evilsocket/opensnitch) also asks, is older and
widely used, and has more kinds of rules, but no map. [Little Snitch for Linux](https://obdev.at/products/littlesnitch-linux/index.html)
comes from the makers of the original, shows its window in the browser, does not ask, and is partly closed.

## What is tested

| | |
| --- | --- |
| Intel and AMD | The service in virtual machines, on kernel 6.12, the usual and the newest one of NixOS |
| ARM | The build, and that the service starts. No virtual machines |
| Apple Silicon | By hand, with the kernel 7.4.0 of [Aurora NixOS](https://github.com/aurora-silicon/nixos-aurora) in an emulator: allowing, denying and asking. On a real MacBook so far only that it runs and shows traffic |
| Ubuntu 24.04 | That the `.deb` and the `.tar.gz` install |
| Not by machines | The window on real desktops, VPNs, and other systems. [Tell us](https://github.com/abdulrahman1s/linux-snitch/issues) what you find |

## Help with it

```console
$ nix develop
$ cargo run -p linux-snitch -- --demo
$ cargo test --workspace
```

[AGENTS.md](AGENTS.md) explains how it works inside, how to test the service safely, and what to look out for. It is
for people as much as for AI agents.

**Your language is missing?** Copy `locales/en`, translate the texts, and add a line to `LANGUAGES` in
[i18n.rs](crates/core/src/i18n.rs). `cargo test -p snitch-core` says what is still missing. The widget has its own
texts in `linux-snitch/translations`.

## License

Copyright (C) 2027 Abdulrahman. [AGPL-3.0](LICENSE): you may use, change and share it, but what you share, or offer over a
network, has to come with its source under the same license. The eBPF program is [MIT](crates/daemon/bpf/LICENSE-MIT) or GPL-2.0,
as the kernel requires. Map: [Natural Earth](https://www.naturalearthdata.com). Places of
addresses: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0).

Linux Snitch is not made by Objective Development, the makers of Little Snitch, and uses nothing of theirs.
