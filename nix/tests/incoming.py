# Connections from outside: only those that the firewall lets through are a question.

machine.wait_for_open_port(8000)
machine.wait_for_open_port(8001)
ask()

with subtest("Closed in the firewall"):
    server.fail("curl -s --max-time 3 http://192.168.1.1:8001")
    assert not show("alerts"), show("alerts")

with subtest("Open"):
    server.succeed("(curl -s --max-time 30 http://192.168.1.1:8000 > /tmp/page; echo $? > /tmp/status) >&2 &")
    waiting = alert()
    assert waiting["direction"] == "in" and waiting["app"] == "open", waiting
    ctl(f"answer {waiting['id']} allow --any")
    server.wait_until_succeeds("grep -x 0 /tmp/status", timeout=10)

with subtest("Denied: no answer at all"):
    ctl("rules add deny --priority --in --app service:open")
    started = time.monotonic()
    server.fail("curl -s --max-time 4 http://192.168.1.1:8000")
    assert time.monotonic() - started > 3, "it was refused, which says that there is something"

# It is here as what comes in must stay as it is.
OUT = f"curl -sf --max-time 5 http://{SERVER}"


def left():
    """Seconds of the pause, by the clock of the day, which clients use."""
    until = show("status")["paused_until"]
    return until and until - int(machine.succeed("date +%s"))


with subtest("A pause allows what goes out, and answers what waits"):
    ctl("rules add deny --priority --out --address 192.168.1.2 --port 80")
    fails(OUT)
    background(f"curl -s --max-time 30 http://{SERVER}:81", "waits")
    alert()
    ctl("pause 5")
    assert status("waits") == 0
    works(OUT)
    assert not show("alerts"), show("alerts")
    entry = [e for e in connections("curl") if e["port"] == 80][0]
    assert entry["last_paused"] and entry["decision"][0] == "deny", entry
    server.fail("curl -s --max-time 4 http://192.168.1.1:8000")
    ctl("resume")
    fails(OUT)

with subtest("It ends by itself, also after a crash and with a clock that is set back"):
    # Slow enough that the server does not find it too long.
    lines = r"printf 'GET / HTTP/1.0\r\n'; while sleep 2 && printf 'A: b\r\n'; do :; done"
    ctl("pause 1")
    background(f"({lines}) | socat -u - TCP:{SERVER}:80", "long")
    started = time.monotonic()
    machine.succeed("date -s '1 hour ago'")
    wait(lambda: 0 < left() <= 61)
    machine.succeed("systemctl kill -s KILL linux-snitch")
    time.sleep(1)
    machine.wait_for_unit("linux-snitch.service")
    wait(lambda: 0 < left() <= 61)
    works(OUT)
    machine.fail("test -e /tmp/long.status")
    assert status("long", timeout=75) != 0
    assert 55 < time.monotonic() - started < 75
    assert left() is None
    fails(OUT)
