import json
import shlex
import time

SERVER = "192.168.1.2"


def ctl(words, where=machine):  # noqa: F821
    return where.succeed(f"snitchctl {words}")


def show(words):
    return json.loads(ctl(f"{words} --json"))


def connections(name):
    """All entries of the app with this name."""
    return [entry for entry in show("connections") if entry["app"]["name"] == name]


def wait(what, seconds=20):
    """Calls it until it returns something."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = what()
        if found:
            return found
        time.sleep(0.2)
    raise Exception(f"nothing after {seconds} seconds. " + ctl("connections"))


def alert():
    """The one that waits."""
    return wait(lambda: show("alerts"))[0]


def scope(command):
    """As in a session of a user: the commands of the test itself are all of one service."""
    return f"systemd-run -q --scope --slice=user.slice bash -c {shlex.quote(command)}"


def works(command):
    return machine.succeed(scope(command))  # noqa: F821


def fails(command):
    return machine.fail(scope(command))  # noqa: F821


def background(command, name):
    """Runs it, and keeps what it says and how it ended in /tmp/NAME."""
    machine.succeed(  # noqa: F821
        f"rm -f /tmp/{name} /tmp/{name}.status; "
        f"( {scope(command)} > /tmp/{name} 2>&1 && echo 0 > /tmp/{name}.status "
        # The driver sets -e, which would end it here.
        f"|| echo $? > /tmp/{name}.status ) >&2 &"
    )


def status(name, timeout=15):
    """How it ended."""

    def ended():
        code, text = machine.execute(f"cat /tmp/{name}.status")  # noqa: F821
        return text if code == 0 else None

    try:
        return int(wait(ended, timeout))
    except Exception as problem:
        raise Exception(f"{name} goes on. Alerts: {ctl('alerts')}") from problem


def ask():
    """Alert mode, with someone who could answer."""
    machine.succeed("systemd-run -q --unit=answerer snitchctl watch --alerts --json")  # noqa: F821
    ctl("mode alert")
    time.sleep(1)


start_all()  # noqa: F821
server.wait_for_unit("answer.service")  # noqa: F821
server.wait_for_open_port(80)  # noqa: F821
machine.wait_for_unit("linux-snitch.service")  # noqa: F821
machine.wait_for_unit("multi-user.target")  # noqa: F821
if show("status")["mode"] == "silent-allow":
    machine.wait_until_succeeds(f"curl -sf --max-time 2 http://{SERVER}", timeout=30)  # noqa: F821
problems = show("status")["problems"]
assert not problems, problems
