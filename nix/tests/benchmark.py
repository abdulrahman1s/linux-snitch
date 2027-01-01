# Numbers for the README, with the service and without it.

import os
import statistics

COUNT = 3000
server.succeed("systemd-run -q --unit=iperf iperf3 -s")
server.wait_for_open_port(5201)
LOOP = (
    "python3 -c 'import socket,time; n=%d; t=time.time()\n"
    'for i in range(n): socket.create_connection(("%s", 80)).close()\n'
    "print((time.time()-t)/n*1e6)'" % (COUNT, SERVER)
)


# A server that is quicker than what is measured, and 16 programs that connect to it.
ACCEPT = """import socket
s = socket.create_server(("", 8081), backlog=4096)
while True: s.accept()[0].close()"""
CONNECT = f"""import multiprocessing, socket, time
def run(_):
    for i in range(500): socket.create_connection(("{SERVER}", 8081)).close()
with multiprocessing.get_context("fork").Pool(16) as pool:
    pool.map(run, range(16), 1)
    start = time.time(); pool.map(run, range(16), 1)
    print((time.time() - start) / 500 * 1e6)"""
server.succeed(f"systemd-run -q --unit=accept $(type -P python3) -c {shlex.quote(ACCEPT)}")
server.wait_for_open_port(8081)


def measure():
    connect = float(machine.succeed(LOOP))
    many = float(machine.succeed(f"python3 -c {shlex.quote(CONNECT)}"))
    report = json.loads(works(f"iperf3 -J -t 4 -c {SERVER}"))
    return connect, many, report["end"]["sum_received"]["bits_per_second"] / 1e9


def service(action):
    machine.succeed(f"systemctl {action} linux-snitch")
    time.sleep(2)


measure()  # The first round is slower, whatever is measured.
rounds = {"with": [], "without": []}
for _ in range(3):
    rounds["with"].append(measure())
    assert show("connections"), "nothing was seen"
    group = "/sys/fs/cgroup/system.slice/linux-snitch.service"
    memory = int(machine.succeed(f"cat {group}/memory.current"))
    # It can be dropped at any time, and is counted for whoever read the file first.
    files = machine.succeed(f"awk '$1 == \"file\" {{ print $2 }}' {group}/memory.stat")
    memory -= int(files)
    service("stop")
    rounds["without"].append(measure())
    service("start")
# In turns and the middle one, as a virtual machine is not equally fast all the time.
middle = {key: [statistics.median(one) for one in zip(*all)] for key, all in rounds.items()}
on, off = middle["with"], middle["without"]
lines = [
    f"one connection: {off[0]:.0f} µs without, {on[0]:.0f} µs with the service",
    f"16 at a time: {off[1]:.0f} µs without, {on[1]:.0f} µs with the service",
    f"throughput: {off[2]:.2f} Gbit/s without, {on[2]:.2f} Gbit/s with the service",
    f"memory of the service: {memory / 1e6:.0f} MB",
    str(rounds),
]
print("\n".join(lines))
with open(os.environ["out"] + "/result.txt", "w") as file:
    file.write("\n".join(lines) + "\n")
