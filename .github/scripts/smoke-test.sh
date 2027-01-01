#!/usr/bin/env bash
# smoke-test.sh: install the .deb of out/ on this computer and use it. Changes the system,
# so it is for the machines of GitHub.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ ${CI:-} == true ]] || { echo "only in CI" >&2; exit 1; }

sudo apt-get install -y -qq ./out/*.deb
systemctl is-active linux-snitch || { sudo journalctl --no-pager -u linux-snitch; exit 1; }
status=$(sudo snitchctl status --json)
jq --exit-status '.problems == []' <<< "$status" || { jq .problems <<< "$status"; exit 1; }

# All of this runs in a service of GitHub, and would count as a part of that.
as_person() { sudo systemd-run --quiet --scope --slice=user.slice "$@"; }

as_person curl -sSf -o /dev/null https://example.com
sleep 2
sudo snitchctl connections
sudo snitchctl connections --json |
  jq --exit-status 'any(.app.name == "curl" and .host == "example.com" and .allowed > 0)' > /dev/null

sudo snitchctl rules add deny --app command:/usr/bin/curl --domain example.com
if as_person curl -sSf -o /dev/null --max-time 10 https://example.com; then
  echo "the rule was ignored" >&2
  exit 1
fi
# The window, with invented data. Broadway is a display without a screen.
sudo apt-get install -y -qq libgtk-4-bin
gtk4-broadwayd :5 &
sleep 1
GDK_BACKEND=broadway BROADWAY_DISPLAY=:5 timeout 8 linux-snitch --demo || [[ $? == 124 ]]

sudo apt-get purge -y -qq linux-snitch
if systemctl is-active --quiet linux-snitch || sudo nft list table inet linux_snitch 2> /dev/null; then
  echo "something is left after the removal" >&2
  exit 1
fi
curl -sSf -o /dev/null https://example.com
