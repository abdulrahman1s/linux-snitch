#!/usr/bin/env bash
# From the .tar.gz: installs into / (as root), and with --remove takes it away again.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ${1:-} == --remove ]]; then
  deb/prerm remove
  find usr -type f -print0 | while IFS= read -r -d '' file; do rm -f "/$file"; done
  rm -rf /usr/lib/linux-snitch /usr/share/noctalia-plugins/linux-snitch
  deb/postrm remove
  echo "Rules and history are still in /var/lib/linux-snitch"
  exit
fi
for program in nft conntrack pkcheck; do
  command -v "$program" > /dev/null || {
    echo "$program is missing: install nftables, conntrack(-tools) and polkit (polkitd on Debian and Ubuntu)" >&2
    exit 1
  }
done
missing=$(ldd usr/bin/linux-snitch | grep "not found" || true)
[[ -z $missing ]] || { echo "The window needs GTK 4.14 and libadwaita 1.5 or newer:" "$missing" >&2; exit 1; }
cp -r usr/. /usr/
deb/postinst configure
