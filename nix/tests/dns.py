# Names are looked up over encrypted connections, and whatever happens, the computer finds names
# again.

FIRST = "tls://dns.example.com 192.168.1.2"
SECOND = "https://backup.example.com/dns-query 198.51.100.2"
count = 0


def dns(words="", where=machine):
    return json.loads(where.succeed(f"snitchctl dns {words} --json"))


def servers():
    return dns()["status"]["servers"]


def look_up(where=machine, seconds=5):
    """One that nobody asked for yet."""
    global count
    count += 1
    name = f"n{count}.wild.example.com"
    found = where.succeed(f"timeout {seconds} getent ahostsv4 {name}")
    assert "192.168.1.2" in found, found
    return name


def cannot_look_up():
    global count
    count += 1
    machine.fail(f"timeout 8 getent ahostsv4 n{count}.wild.example.com")


def encrypts(where=machine):
    """Does it work, and does nothing leave for port 53 meanwhile?"""
    where.succeed(
        "systemd-run -q --unit=sniff tcpdump --immediate-mode -Uni any -w /tmp/53.pcap "
        "'port 53 and not net 127.0.0.0/8'"
    )
    where.wait_until_succeeds("test -e /tmp/53.pcap")
    time.sleep(1)
    for _ in range(3):
        look_up(where)
    time.sleep(1)
    where.succeed("systemctl stop sniff")
    seen = where.succeed("tcpdump -nr /tmp/53.pcap 2>/dev/null; rm /tmp/53.pcap")
    assert not seen, seen


def connected(where=machine):
    where.wait_until_succeeds(
        "snitchctl dns --json | jq -e '.status.running and .status.connected'", timeout=30
    )


def disconnected(where=machine):
    where.wait_until_succeeds(
        "snitchctl dns --json | jq -e '.status.connected | not'", timeout=30
    )


def choose(*servers, also=""):
    machine.succeed(f"snitchctl dns set {' '.join(shlex.quote(one) for one in servers)} {also}")


def files(where):
    """What encrypted DNS could leave behind."""
    return where.succeed(
        "set +e; stat -c '%F %a %U %G %N' /etc/resolv.conf; cat /etc/resolv.conf; "
        "ls -d /etc/*.before-linux-snitch /run/systemd/resolved.conf.d/* 2>/dev/null; "
        "grep -h nameserver /run/systemd/resolve/resolv.conf 2>/dev/null; true"
    )


for unit in ["first", "second"]:
    server.wait_for_unit(f"{unit}.service")
server.wait_for_open_port(853, "192.168.1.2")
server.wait_for_open_port(443, "198.51.100.2")
before = files(machine)

with subtest("Nothing happens until someone wants it"):
    look_up()
    machine.fail("systemctl is-active linux-snitch-dns")
    assert dns()["settings"]["on"] is False
    # A test changes nothing either.
    machine.succeed(f"snitchctl dns test '{FIRST}'")
    assert files(machine) == before, files(machine)
    machine.fail("snitchctl dns test 'tls://wrong.example.com 192.168.1.2'")
    # Only the one to test was asked, and not those that would be used.
    time.sleep(2)
    asked = {one["address"] for one in connections("Linux Snitch DNS")}
    assert asked == {"192.168.1.2"}, asked

with subtest("Who changes it is asked for a password"):
    settings = dns()["settings"]
    for words in [f"set '{FIRST}'", "on", "pause", f"test '{FIRST}'"]:
        command = shlex.quote(f"snitchctl dns {words}")
        refused = machine.fail(f"su alice -c {command} 2>&1")
        assert "nothing here can ask" in refused, refused
    machine.succeed("su alice -c 'snitchctl dns'")
    # The names tell where somebody was.
    machine.fail("su alice -c 'snitchctl dns log'")
    assert dns()["settings"] == settings
    assert files(machine) == before
    machine.succeed("su bob -c " + shlex.quote(f"snitchctl dns set '{FIRST}' '{SECOND}'"))
    machine.succeed("su bob -c 'snitchctl dns on'")
    connected()

with subtest("Encrypted, with each protocol"):
    encrypts()
    assert servers()[0]["answered"] > 0, servers()
    stamp = machine.succeed("cat /etc/provider/stamp").strip()
    for server_to_try in [
        "https://dns.example.com/dns-query 192.168.1.2",
        "h3://dns.example.com/dns-query 192.168.1.2",
        "quic://dns.example.com 192.168.1.2",
        stamp,
        FIRST,
    ]:
        # While it runs: nothing is restarted for that.
        choose(server_to_try, SECOND)
        encrypts()
        now = servers()
        print(now[0])
        assert now[0]["answered"] >= 3 and now[1]["asked"] == 0, now
        assert now[0]["reused"] > 0, now
    assert machine.succeed("systemctl show -P NRestarts linux-snitch-dns").strip() == "0"
    print(machine.succeed("systemd-analyze security linux-snitch-dns --no-pager | tail -1"))

with subtest("Answers are whole"):
    answer = machine.succeed("dig +bufsize=512 large.example.com TXT @127.0.5.3")
    assert "qrst" in answer and "NOERROR" in answer, answer
    machine.succeed("dig nothing.example.com @127.0.5.3 | grep NXDOMAIN")

with subtest("Connections still have names"):
    name = look_up()
    works(f"curl -sf --max-time 5 http://{name}")
    wait(lambda: [one for one in connections("curl") if one["host"] == name])
    # The resolver itself is one of the programs.
    wait(lambda: connections("Linux Snitch DNS"))

with subtest("Names of the network are asked there"):
    assert "192.168.1.7" in machine.succeed("dig +short nas.home.arpa @127.0.5.3")

with subtest("The second one answers while the first does not, and then the first again"):
    server.succeed("systemctl stop first")
    encrypts()
    assert servers()[1]["answered"] > 0, servers()
    assert servers()[0]["health"] == "down", servers()
    server.succeed("systemctl start first")
    server.wait_for_open_port(853, "192.168.1.2")
    wait(lambda: servers()[0]["health"] != "down", 60)
    answered = servers()[0]["answered"]
    look_up()
    assert servers()[0]["answered"] > answered, servers()

with subtest("Without any server nothing goes out unencrypted, and the user hears of it"):
    server.succeed("systemctl stop first second")
    machine.succeed(
        "systemd-run -q --unit=sniff tcpdump --immediate-mode -Uni any -w /tmp/53.pcap "
        "'port 53 and not net 127.0.0.0/8'"
    )
    time.sleep(1)
    cannot_look_up()
    machine.succeed("systemctl stop sniff")
    seen = machine.succeed("tcpdump -nr /tmp/53.pcap 2>/dev/null")
    assert not seen, seen
    wait(lambda: "problem-dns-unreachable" in show("status")["problems"], 60)
    # A login page is in this network.
    ctl("dns pause 1")
    look_up()
    ctl("dns resume")
    cannot_look_up()
    server.succeed("systemctl start first second")
    machine.wait_until_succeeds("getent ahostsv4 back.wild.example.com", timeout=60)
    wait(lambda: not show("status")["problems"], 60)

with subtest("Killed and frozen"):
    machine.succeed("systemctl kill -s KILL linux-snitch-dns")
    machine.wait_until_succeeds("timeout 2 getent ahostsv4 k1.wild.example.com", timeout=5)
    connected()
    machine.succeed("systemctl kill -s STOP linux-snitch-dns")
    machine.wait_until_succeeds("timeout 2 getent ahostsv4 k2.wild.example.com", timeout=60)
    connected()
    encrypts()
    # Not even for a moment the servers of before.
    machine.fail("journalctl -b -u linux-snitch-dns-undo --grep Starting")

with subtest("If it cannot start at all, the computer asks as before"):
    machine.succeed("systemctl reset-failed linux-snitch-dns")
    for _ in range(8):
        machine.execute("systemctl kill -s KILL linux-snitch-dns")
        time.sleep(0.5)
    machine.wait_until_succeeds("timeout 2 getent ahostsv4 k3.wild.example.com", timeout=20)
    wait(lambda: files(machine) == before)
    machine.succeed("journalctl -b -u linux-snitch-dns-undo --grep Starting")
    wait(lambda: "problem-dns-stopped" in show("status")["problems"], 60)
    machine.succeed("systemctl restart linux-snitch")
    connected()
    wait(lambda: not show("status")["problems"], 60)

with subtest("The filter and the resolver do not need each other"):
    machine.succeed("systemctl stop linux-snitch")
    look_up()
    machine.succeed("systemctl start linux-snitch")
    connected()
    encrypts()

with subtest("Turned off, everything is as it was"):
    ctl("dns off")
    disconnected()
    # systemd-resolved writes its files a moment later.
    wait(lambda: files(machine) == before)
    wait(lambda: "ActiveState=inactive" in machine.succeed("systemctl show linux-snitch-dns"), 5)
    look_up()

with subtest("After a restart of the computer"):
    ctl("dns on")
    connected()
    machine.shutdown()
    machine.start()
    machine.wait_for_unit("multi-user.target")
    connected()
    encrypts()
    ctl("dns off")
    disconnected()

with subtest("With resolvconf, from the configuration"):
    where = with_resolvconf
    where.wait_for_unit("multi-user.target")
    connected(where)
    assert dns("status", where)["status"]["manager"] == "resolvconf"
    encrypts(where)
    where.succeed("snitchctl dns off")
    disconnected(where)
    assert "192.168.1.2" in where.succeed("cat /etc/resolv.conf")
    assert "127.0.5.3" not in where.succeed("cat /etc/resolv.conf")
    look_up(where)
    usual = files(where)
    where.succeed("snitchctl dns on")
    connected(where)
    # Something else writes the file again.
    where.succeed("resolvconf -u")
    encrypts(where)
    where.succeed("snitchctl dns off")
    disconnected(where)
    assert files(where) == usual, files(where)

with subtest("With a file that nobody manages"):
    where = with_a_file
    where.wait_for_unit("multi-user.target")
    look_up(where)
    where.succeed(f"snitchctl dns set '{FIRST}'")
    where.succeed("snitchctl dns on")
    connected(where)
    assert dns("status", where)["status"]["manager"] == "file"
    encrypts(where)
    # A program that takes it over is noticed, and the place taken back.
    where.succeed("rm /etc/resolv.conf; echo nameserver 192.168.1.2 > /etc/resolv.conf")
    connected(where)
    encrypts(where)
    where.succeed("snitchctl dns off")
    disconnected(where)
    look_up(where)
    where.succeed("rm /etc/resolv.conf; install -m 664 -g users /dev/null /etc/resolv.conf")
    where.succeed("echo nameserver 192.168.1.2 > /etc/resolv.conf")
    usual = files(where)
    where.succeed("snitchctl dns on")
    connected(where)
    # As if the package was removed without asking anyone.
    where.succeed("systemctl stop linux-snitch linux-snitch-dns; snitch-dns undo")
    assert files(where) == usual, files(where)
