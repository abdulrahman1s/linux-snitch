#!/usr/bin/env python3
"""The licenses of all libraries that are inside the programs, as most of them want to be
passed on with their text. Equal texts are written once."""

import json
import subprocess
from pathlib import Path

target = subprocess.check_output(["rustc", "--print", "host-tuple"], text=True).strip()
command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
metadata = json.loads(subprocess.check_output(command))
packages = {package["id"]: package for package in metadata["packages"]}
nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}

# Not those that only build or test.
inside, waiting = set(), list(metadata["workspace_members"])
while waiting:
    one = waiting.pop()
    if one not in inside:
        inside.add(one)
        used = (dep for dep in nodes[one]["deps"] if any(k["kind"] is None for k in dep["dep_kinds"]))
        waiting.extend(dep["pkg"] for dep in used)

texts: dict[str, list[str]] = {}
for package in sorted((packages[one] for one in inside), key=lambda one: one["name"]):
    if not package["source"]:
        continue
    name = f"{package['name']} {package['version']} ({package['license'] or 'see below'})"
    folder = Path(package["manifest_path"]).parent
    files = [
        file
        for file in sorted(folder.rglob("*"))
        if file.is_file() and file.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))
        and file.suffix not in (".py", ".rs", ".json")
    ]
    # Some leave them out, and say only which it is.
    for text in {file.read_text(errors="replace").strip() for file in files} or {package["repository"] or ""}:
        texts.setdefault(text, []).append(name)

print("Libraries that are inside the programs, and their licenses.")
for text, names in sorted(texts.items(), key=lambda one: one[1]):
    print("\n" + "-" * 80 + "\n" + "\n".join(names) + "\n\n" + text)
