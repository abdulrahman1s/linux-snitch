# What the configuration says.

state = show("status")
assert state["mode"] == "silent-deny", state["mode"]
assert state["home"] == [30.04, 31.24], state["home"]
rule = [rule for rule in state["rules"] if rule["origin"] == "system"]
assert len(rule) == 1 and rule[0]["notes"] == "From the configuration", rule
assert state["places"], "the database of places was not found"

works("curl -sf --max-time 5 http://www.example.test")
fails("curl -sf --max-time 5 http://www.example.test:81")
machine.fail(f"snitchctl rules delete {rule[0]['id']}")

print(machine.succeed("systemd-analyze security linux-snitch --no-pager"))
machine.succeed("test -e /run/current-system/sw/share/noctalia-plugins/linux-snitch/plugin.toml")
machine.succeed("systemctl --user --global is-enabled linux-snitch")

with subtest("Who lets more through is asked for a password"):
    allow = "snitchctl rules add allow --domain example.test --port 81"
    # Nothing can ask alice here. For bob the answer is in the configuration of this test.
    refused = machine.fail(f"su alice -c '{allow}' 2>&1")
    assert "nothing here can ask" in refused, refused
    fails("curl -sf --max-time 5 http://www.example.test:81")
    machine.succeed(f"su bob -c '{allow}'")
    works("curl -sf --max-time 5 http://www.example.test:81")

with subtest("A backup brings everything back, or changes nothing"):

    def own():
        """What the user decided, without what changes by itself."""
        state = show("status")
        rules = [rule for rule in state["rules"] if rule["origin"] == "user"]
        rules = [(rule["action"], rule["remote"], rule["ports"]) for rule in rules]
        lists = [(entry["name"], entry["url"]) for entry in state["lists"]]
        return rules, lists, state["profiles"], state["settings"]

    # It cannot be downloaded here, but that is no reason to forget it.
    ctl("lists add Mine https://www.example.test/list --hours 5")
    before = own()
    machine.succeed("su bob -c 'snitchctl backup /tmp/backup.json'")
    mode = machine.succeed("stat -c '%a %U' /tmp/backup.json").strip()
    assert mode == "600 bob", mode

    ctl(f"rules delete {[r for r in show('rules') if r['origin'] == 'user'][0]['id']}")
    ctl("lists delete 1")
    ctl("rules add deny --domain other.example.test")
    fails("curl -sf --max-time 5 http://www.example.test:81")
    changed = own()
    machine.succeed("install -o alice -m 600 /tmp/backup.json /tmp/alice.json")
    refused = machine.fail("su alice -c 'snitchctl restore /tmp/alice.json --replace' 2>&1")
    assert "nothing here can ask" in refused, refused
    # The last rule is wrong, the others are not.
    machine.succeed(
        "jq '.rules += [{action: \"deny\", ports: [9, 1]}]' /tmp/backup.json > /tmp/wrong.json"
    )
    refused = machine.fail("snitchctl restore /tmp/wrong.json --replace 2>&1")
    assert "wrong order" in refused, refused
    assert own() == changed, own()

    machine.succeed("su bob -c 'snitchctl restore /tmp/backup.json --replace'")
    assert own() == before, own()
    works("curl -sf --max-time 5 http://www.example.test:81")
    # Rules of the configuration are neither saved nor removed.
    assert [one["id"] for one in show("rules") if one["origin"] == "system"] == [rule[0]["id"]]
    machine.succeed("systemctl restart linux-snitch")
    machine.wait_until_succeeds("snitchctl status")
    assert own() == before, own()

with subtest("In a terminal the password can be typed"):
    machine.succeed("echo alice:right | chpasswd")
    change = "terminal alice {} 'snitchctl mode silent-allow' 2>&1"
    refused = machine.fail(change.format("wrong"))
    assert "nothing was changed" in refused, refused
    assert show("mode") == "silent-deny"
    machine.succeed(change.format("right"))
    assert show("mode") == "silent-allow"
    # Back to stricter needs none.
    machine.succeed("su alice -c 'snitchctl mode silent-deny'")
