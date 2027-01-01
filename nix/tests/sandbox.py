# What is between a program and the network does not hide it.

# Traffic of containers to the local network is not looked at.
FAR = "198.51.100.2"

with subtest("pasta, as the sandboxes of Nixbox use it"):
    machine.succeed(
        "systemd-run -q --wait --uid=alice --slice=sandboxed.slice --unit=sandboxed-demo@1-2.service "
        f"/run/current-system/sw/bin/pasta --config-net -- /run/current-system/sw/bin/curl -sf --max-time 10 http://{SERVER}:81"
    )
    found = wait(lambda: [e for e in show("connections") if e["port"] == 81])
    assert {e["app"]["id"] for e in found} == {"app:com.sandboxed.demo"}, found
    # Not counted twice, inside and outside.
    assert sum(e["allowed"] for e in found) == 1, found

with subtest("A container"):
    machine.wait_for_unit("docker.service")
    machine.succeed("docker load < /etc/image.tar.gz")
    works(f"docker run --rm --name shop web:1 /bin/curl -sf --max-time 10 http://{FAR}:80")
    found = wait(lambda: [e for e in show("connections") if e["app"]["kind"] == "container"])
    assert {e["app"]["id"] for e in found} == {"container:shop"}, found
    assert {e["address"] for e in found} == {FAR}, found

with subtest("A rule about it"):
    ctl("rules add deny --app container:shop")
    fails(f"docker run --rm --name shop web:1 /bin/curl -sf --max-time 5 http://{FAR}:80")
    works(f"curl -sf --max-time 5 http://{FAR}:80")
