#!/usr/bin/env bash
# set-version.sh <version>: of all programs, in Cargo.toml and Cargo.lock, which Nix reads too.
set -euo pipefail
cd "$(dirname "$0")/../.."

version=${1:?which version?}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "$version is no version" >&2; exit 1; }
names=$(sed -n 's/^name = "\(.*\)"$/\1/p' crates/*/Cargo.toml | tr '\n' ' ')

# Only the first version after it: dependencies have versions as well.
awk -v version="$version" '
  /^\[workspace\.package\]$/ { own = 1 }
  own && /^version = / { $0 = "version = \"" version "\""; own = 0; found = 1 }
  { print }
  END { exit !found }
' Cargo.toml > Cargo.toml.new
awk -v version="$version" -v names="$names" '
  BEGIN { count = split(names, list, " "); for (i in list) member["name = \"" list[i] "\""] = 1 }
  $0 in member { own = 1 }
  own && /^version = / { $0 = "version = \"" version "\""; own = 0; found++ }
  { print }
  END { exit found != count }
' Cargo.lock > Cargo.lock.new
mv Cargo.toml.new Cargo.toml
mv Cargo.lock.new Cargo.lock
