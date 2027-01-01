# Whatever happens to the service, the network goes on.


def online(seconds):
    started = time.monotonic()
    machine.wait_until_succeeds(scope(f"curl -sf --max-time 2 http://{SERVER}"), timeout=seconds)
    return time.monotonic() - started


with subtest("Killed"):
    machine.succeed("systemctl kill -s KILL linux-snitch")
    online(3)
    machine.wait_for_unit("linux-snitch.service")

with subtest("Killed while a connection waits"):
    ask()
    background(f"curl -s --max-time 60 http://{SERVER}", "waits")
    alert()
    machine.succeed("systemctl kill -s KILL linux-snitch")
    # The packet is gone with the queue, and TCP sends it again.
    assert status("waits", timeout=30) == 0
    machine.wait_for_unit("linux-snitch.service")
    machine.succeed("systemctl stop answerer || true")

with subtest("Frozen"):
    ctl("mode silent-allow")
    before = machine.succeed("systemctl show -P NRestarts linux-snitch")
    machine.succeed("systemctl kill -s STOP linux-snitch")
    seconds = online(40)
    print(f"online again after {seconds:.0f} seconds")
    machine.wait_for_unit("linux-snitch.service")
    assert machine.succeed("systemctl show -P NRestarts linux-snitch") != before

with subtest("Stopped: nothing is left"):
    works(f"curl -sf --max-time 5 http://{SERVER}")
    wait(lambda: connections("curl"))
    machine.succeed("systemctl stop linux-snitch")
    machine.fail("nft list table inet linux_snitch")
    online(3)

with subtest("Started again: it remembers"):
    machine.succeed("systemctl start linux-snitch")
    assert connections("curl")


def notice():
    """The next one, for a program that says it can show it."""
    request = json.dumps({"watch": {"alerts": False, "notices": True}})
    watch = f"(echo {shlex.quote(request)}; sleep 40) | socat - UNIX:/run/linux-snitch/socket"
    line = machine.succeed(f"set +o pipefail; {watch} | grep -m 1 '^{{\"notice\"'")
    return json.loads(line)["notice"]


with subtest("New apps: none on the first day, later joined, and kept until someone is there"):
    internet = "http://198.51.100.2"
    file = "/var/lib/linux-snitch/apps.json"
    works(f"curl -sf --max-time 5 {internet}")
    machine.succeed("systemctl stop linux-snitch")
    apps = json.loads(machine.succeed(f"cat {file}"))
    assert apps["early"] == 1 and not apps["waiting"], apps
    # Two days later.
    apps["since"] -= 2 * 86400
    machine.succeed(f"echo {shlex.quote(json.dumps(apps))} > {file}")
    machine.succeed("systemctl start linux-snitch")
    told = notice()
    assert told["summary"] and told["count"] == 1, told
    machine.succeed("systemd-run -q --unit=watch -p StandardOutput=file:/tmp/watch snitchctl watch")
    time.sleep(1)
    works(f"curl -sf --max-time 5 {internet}")
    works("socat -u OPEN:/dev/null TCP:198.51.100.2:80")
    works("python3 -c 'import urllib.request as r; r.urlopen(\"http://198.51.100.2\", timeout=5)'")
    wait(lambda: "first connection: socat1 → 198.51.100.2" in machine.succeed("cat /tmp/watch"))
    machine.succeed("systemctl restart linux-snitch")
    told = notice()
    names = [new["app"]["name"] for new in told["apps"]]
    assert told["count"] == 2 and names[0] == "socat1" and "curl" not in names, told

with subtest("No notice in the mode that asks"):
    ask()
    background("quick-b tcp 198.51.100.2 80 1", "asked")
    ctl(f"answer {alert()['id']} allow --for once")
    machine.succeed("systemctl stop linux-snitch")
    apps = json.loads(machine.succeed(f"cat {file}"))
    assert any("quick-b" in app for app in apps["known"]) and not apps["waiting"], apps
