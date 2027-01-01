# A connection is held until someone answers, and the answer counts.

with subtest("Silent: everything is allowed, and seen"):
    background("timeout 60 snitchctl log --follow --json", "follow")
    works("curl -sf http://www.example.test | grep hello")
    entry = wait(lambda: [e for e in connections("curl") if e.get("host") == "www.example.test"])[0]
    assert entry["allowed"] >= 1 and entry["unconfirmed"], entry

ask()

with subtest("TCP waits, then works"):
    background("curl -s --max-time 30 http://www.example.test", "allowed")
    waiting = alert()
    assert (waiting["app"], waiting["port"]) == ("curl", 80), waiting
    assert waiting["server"] == "www.example.test", waiting
    time.sleep(3)
    machine.fail("test -e /tmp/allowed.status")
    ctl(f"answer {waiting['id']} allow --this-port")
    assert status("allowed") == 0
    machine.succeed("grep hello /tmp/allowed")

with subtest("The rule is for the domain, so the next one does not ask"):
    works("curl -sf --max-time 5 http://other.example.test")
    assert not show("alerts")

with subtest("Denied: it fails at once, and not after the time of TCP"):
    background("curl -s --max-time 30 http://www.example.test:81", "denied")
    waiting = alert()
    ctl(f"answer {waiting['id']} deny --this-port")
    assert status("denied", timeout=5) == 7
    started = time.monotonic()
    fails("curl -s --max-time 30 http://www.example.test:81")
    assert time.monotonic() - started < 5, "a denied connection hangs"
    entry = [e for e in connections("curl") if e["port"] == 81][0]
    assert entry["denied"] >= 2 and not entry["unconfirmed"], entry

with subtest("The log has a line for each, also for what waited"):
    lines = show("log --app curl")
    assert {(line["port"], line["allowed"]) for line in lines} == {(80, True), (81, False)}, lines
    assert all(line["server"].endswith("example.test") for line in lines), lines
    assert show("log --app curl --denied") == [line for line in lines if not line["allowed"]]
    # TCP sends again what was held for seconds, which is no new connection. But curl tries
    # both IPv4 and IPv6 when it has to wait.
    asked = [line for line in lines if line["server"] == "www.example.test" and line["port"] == 80]
    assert sum(line["count"] for line in asked) in (2, 3), lines
    # It tells each second.
    last = lines[-1]["id"]
    wait(lambda: f'"id":{last},' in machine.succeed("cat /tmp/follow"), 5)

with subtest("The window does not ask about itself when the service of the user started it"):
    machine.succeed(
        "systemd-run -q --wait --unit=linux-snitch-alerts "
        "$(command -v curl) -sf --max-time 5 http://www.example.test:81"
    )
    assert not show("alerts")

with subtest("Its own connections are shown, too"):
    ctl("lists add Own https://www.example.test/list")
    ours = lambda: [e for e in connections("Linux Snitch") if "snitchd" in e["process"]]
    wait(ours, 20)
    assert ours()[0]["allowed"] and not ours()[0]["denied"], ours()
    assert not show("alerts")
    ctl(f"lists delete {[l for l in show('lists') if l['name'] == 'Own'][0]['id']}")

with subtest("IPv6, without a name"):
    background("curl -s --max-time 30 'http://[fd00::3]:81'", "six")
    waiting = alert()
    assert waiting["server"] == "fd00::3", waiting
    ctl(f"answer {waiting['id']} allow --host")
    assert status("six") == 0

with subtest("UDP"):
    for answer, lines in ("deny", 0), ("allow", 1):
        # The program sends three times, which is one question.
        send = "for i in 1 2 3; do echo ping; sleep 0.5; done"
        background(f"({send}; sleep 4) | timeout 8 socat - UDP:{SERVER}:9000", f"udp-{answer}")
        waiting = alert()
        assert waiting["protocol"] == "udp" and len(show("alerts")) == 1, waiting
        ctl(f"answer {waiting['id']} {answer} --host --for once")
        status(f"udp-{answer}")
        found = int(machine.succeed(f"grep -c ping /tmp/udp-{answer} || true"))
        assert (found >= lines) if lines else found == 0, f"{answer}: {found} answers"
        wait(lambda: not show("alerts"))

with subtest("A rule that changes ends what it was open for"):
    # A request that never ends.
    lines = r"printf 'GET / HTTP/1.0\r\n'; while sleep 0.5 && printf 'A: b\r\n'; do :; done"
    background(f"({lines}) | socat -u - TCP:{SERVER}:80", "long")
    ctl(f"answer {alert()['id']} allow --host")
    time.sleep(2)
    machine.fail("test -e /tmp/long.status")
    ctl("rules add deny --priority --address 192.168.1.2")
    assert status("long") != 0
    fails("curl -s --max-time 5 http://www.example.test")
    for rule in show("rules"):
        if rule["priority"] and rule["origin"] not in ("factory", "system"):
            ctl(f"rules delete {rule['id']}")

# A program without rules so far.
CONNECT = f"""python3 -c 'import socket; socket.create_connection(("{SERVER}", 81), 3)'"""

with subtest("Nobody answers"):
    machine.succeed("systemctl stop answerer")
    works(CONNECT)

with subtest("Silent deny"):
    ctl("mode silent-deny")
    fails(CONNECT)
    ctl("mode silent-allow")

with subtest("A group of rules denies, but never against a rule of the user"):
    ctl("groups add Test https://www.example.test/test.lsrules")
    group = wait(lambda: [g for g in show("groups") if g["problem"]])[0]
    ctl(f"groups disable {group['id']}")
    # Nobody serves it over https here, so it is put where the download would be.
    rules = {
        "rules": [{"process": "any", "action": "allow", "remote-addresses": "198.51.100.2"}],
        "denied-remote-addresses": ["198.51.100.0/24"],
    }
    file = f"/var/lib/linux-snitch/lists/{group['id']}.txt"
    machine.succeed(f"mkdir -p $(dirname {file}); echo {shlex.quote(json.dumps(rules))} > {file}")
    machine.succeed("systemctl restart linux-snitch")
    group = show("groups")[0]
    assert (group["size"], group["allowing"]) == (2, 1), group
    background(f"({lines}) | socat -u - TCP:198.51.100.2:80", "group")
    time.sleep(2)
    machine.fail("test -e /tmp/group.status")
    ctl(f"groups enable {group['id']}")
    assert status("group") != 0
    fails("curl -s --max-time 5 http://198.51.100.2")
    ctl("rules add allow --address 198.51.100.0/24")
    works("curl -sf --max-time 5 http://198.51.100.2")

with subtest("A data limit ends the download, and nothing else"):
    curl = connections("curl")[0]["app"]["id"]
    background("curl -s http://198.51.100.2/endless", "download")
    limit = json.loads(ctl(f"limits add block 3MB day --app {curl} --json"))["id"]
    usage = lambda: [u for u in show("limits") if u["limit"]["id"] == limit][0]  # noqa: E731
    wait(lambda: usage()["used"] >= 3_000_000)
    # It only receives, so nothing that it sends could be refused.
    assert status("download", timeout=10) != 0
    fails("curl -s --max-time 5 http://198.51.100.2")
    reason = [e["decision"] for e in connections("curl") if e["address"] == "198.51.100.2"]
    assert any(one == ["deny", {"limit": limit}] for one in reason), reason
    # The local network goes on.
    works("curl -sf --max-time 5 http://192.168.1.2")
    machine.succeed("systemctl restart linux-snitch")
    assert usage()["used"] >= 3_000_000, usage()
    fails("curl -s --max-time 5 http://198.51.100.2")
    ctl(f"limits allow {limit}")
    works("curl -sf --max-time 5 http://198.51.100.2")
    ctl(f"limits delete {limit}")

with subtest("One for all apps leaves the system what it needs"):
    # Names come from the internet now.
    machine.succeed("resolvectl dns eth1 198.51.100.2")
    limit = json.loads(ctl("limits add block 1MB day --json"))["id"]
    wait(lambda: [u for u in show("limits") if u["used"] >= 1_000_000])
    fails("curl -s --max-time 5 http://198.51.100.2")
    machine.succeed("resolvectl flush-caches && resolvectl query other.example.test")
    ctl(f"limits delete {limit}")

with subtest("Only members of the group may ask"):
    machine.succeed("su alice -c 'snitchctl status'")
    machine.fail("su nobody -s /bin/sh -c 'snitchctl status'")
