#!/usr/bin/env bash
# install-data.sh <folder>: everything but the programs, as it is in /usr.
set -euo pipefail
target=$(realpath -m "${1:?where to?}")
cd "$(dirname "$0")/.."

id=io.github.abdulrahman1s.LinuxSnitch
data=crates/app/data
completions=crates/cli/completions
share=$target/share

install -Dm644 "$data/$id.desktop" -t "$share/applications"
install -Dm644 "$data/$id.metainfo.xml" -t "$share/metainfo"
install -Dm644 "$data/$id.svg" -t "$share/icons/hicolor/scalable/apps"
install -Dm644 "$completions/snitchctl.bash" "$share/bash-completion/completions/snitchctl"
install -Dm644 "$completions/_snitchctl" -t "$share/zsh/site-functions"
install -Dm644 "$completions/snitchctl.fish" -t "$share/fish/vendor_completions.d"
install -Dm644 "packaging/$id.policy" -t "$share/polkit-1/actions"

# The widget for Noctalia, in the form of a repository of plugins.
install -Dm644 catalog.toml -t "$share/noctalia-plugins"
cp -r linux-snitch "$share/noctalia-plugins/"
chmod -R u+w "$share/noctalia-plugins"
