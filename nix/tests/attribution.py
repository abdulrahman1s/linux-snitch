# Programs that are gone before anyone could look at them.

COUNT = 500
ports = [(80, "tcp", "quick-a"), (81, "tcp", "quick-b")]
for port, protocol, name in ports:
    background(f"{name} {protocol} {SERVER} {port} {COUNT}", name)
for _, _, name in ports:
    assert status(name, timeout=120) == 0, machine.succeed(f"cat /tmp/{name}")

for port, _, name in ports:
    entries = wait(lambda: connections(name))
    wrong = [e for e in show("connections") if e["port"] == port and e["app"]["name"] not in (name, "curl", "backdoor")]
    assert not wrong, wrong
    counted = sum(e["allowed"] for e in entries)
    # A port can be used again before the count of its last connection is over.
    assert COUNT * 0.99 <= counted <= COUNT, f"{name}: {counted} of {COUNT}"

with subtest("Datagrams that nobody waits for"):
    works(f"quick-b udp {SERVER} 9000 100")
    found = wait(lambda: [e for e in show("connections") if e["port"] == 9000])
    names = {e["app"]["name"] for e in found}
    assert names == {"quick-b"}, names

with subtest("ping"):
    works(f"ping -c 2 {SERVER}")
    found = wait(lambda: [e for e in show("connections") if e["protocol"] == "icmp" and e["direction"] == "out"])
    assert "ping" in {e["app"]["name"] for e in found}, found

with subtest("How much was sent"):
    before = sum(e["received"] for e in connections("iperf3"))
    server.succeed("systemd-run -q --unit=iperf iperf3 -s")
    server.wait_for_open_port(5201)
    works(f"iperf3 -c {SERVER} -R -n 50M")
    time.sleep(3)
    received = sum(e["received"] for e in connections("iperf3")) - before
    assert 50e6 < received < 60e6, received

with subtest("A program that started itself through /proc/self/exe is not this service"):
    # Its own rules would not count, and nobody would see what it did.
    works(f"quick-self udp {SERVER} 9001 50")
    found = wait(lambda: [e for e in show("connections") if e["port"] == 9001])
    names = {e["app"]["name"] for e in found}
    assert not names & {"snitchd", "Linux Snitch"}, names
