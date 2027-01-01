"""Runs a command as a user on a terminal of its own, and types a word at each question for a password.

terminal.py USER WORD COMMAND"""

import os
import pty
import sys

name, word, command = sys.argv[1:]
child, terminal = pty.fork()
if child == 0:
    # In a session, as after a login: polkit does not ask in terminals outside of one.
    login = f"systemd-run -q --pty --wait --collect -p PAMName=login -p User={name}".split()
    path = f"--setenv=PATH={os.environ['PATH']}"
    os.execvp(login[0], [*login, path, "sh", "-c", command])
said, typed = b"", 0
while True:
    try:
        part = os.read(terminal, 4096)
    except OSError:  # It ended.
        break
    if not part:
        break
    said += part
    if said.lower().count(b"password: ") > typed:
        typed += 1
        os.write(terminal, word.encode() + b"\n")
print(said.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
