# Cloudflare WARP sends its own packets around its tunnel with a mark that has to be
# exactly this one. If anything adds to it, they go into the tunnel, which is a loop.

MARK = "0x100cf"
machine.succeed(
    # Answers have no mark, so the checks for forged addresses would stop them.
    "for i in all default eth1; do sysctl -w net.ipv4.conf.$i.rp_filter=0; done",
    "ip route add blackhole default table 100",
    f"ip rule add not fwmark {MARK} lookup 100",
)


def reached(mark):
    return machine.execute(f"other-route tcp {SERVER} 80 1 {mark}")[0] == 0


assert not reached("0"), "the rule does nothing"
assert reached(MARK), "a packet lost its mark"

with subtest("Also if the packet waited"):
    ask()
    background(f"other-route tcp {SERVER} 80 1 {MARK}", "marked")
    ctl(f"answer {alert()['id']} allow")
    assert status("marked") == 0, machine.succeed("cat /tmp/marked")
