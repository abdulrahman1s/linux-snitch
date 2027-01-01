#!/usr/bin/env bash
# pack.sh: build for the libraries of this computer, and put a .deb and a .tar.gz into out/,
# with their checksums. Meant for Ubuntu 24.04, after packaging/build-dependencies.sh: what
# is built there also runs on everything newer.
set -euo pipefail
cd "$(dirname "$0")/../.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
processor=$(dpkg --print-architecture)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root

# Ubuntu 24.04 does not have it yet.
layer_shell=1.3.0
archive=${LAYER_SHELL_ARCHIVE:-$work/layer-shell.tar.gz}
[[ -e $archive ]] || curl --fail --silent --show-error --location --retry 3 --output "$archive" \
  "https://github.com/wmww/gtk4-layer-shell/archive/refs/tags/v$layer_shell.tar.gz"
echo "1ebb01ab14e98afd1727f68f64981c37bd23305b1f131f5667c02b94cf593192  $archive" | sha256sum --check --quiet
tar -xzf "$archive" -C "$work"
meson setup "$work/build" "$work/gtk4-layer-shell-$layer_shell" --prefix="$work/libraries" --libdir=lib \
  --buildtype=release -Dintrospection=false -Dvapi=false -Dexamples=false -Ddocs=false -Dtests=false
meson install -C "$work/build" --quiet
export PKG_CONFIG_PATH=$work/libraries/lib/pkgconfig

# libbpf-cargo formats what it writes.
rustup component add rustfmt
cargo build --release --locked --workspace
install -Dm755 -t "$root/usr/bin" target/release/{linux-snitch,snitch-dns,snitchctl,snitchd}
install -Dm644 -t "$root/usr/lib/linux-snitch" "$work/libraries/lib/libgtk4-layer-shell.so.0"
strip "$root/usr/lib/linux-snitch/libgtk4-layer-shell.so.0"
patchelf --set-rpath '$ORIGIN/../lib/linux-snitch' "$root/usr/bin/linux-snitch"
packaging/install-data.sh "$root/usr"
install -Dm644 -t "$root/usr/lib/systemd/system" packaging/linux-snitch{,-dns,-dns-undo}.service
install -Dm644 -t "$root/usr/lib/systemd/user" packaging/linux-snitch-alerts.service
install -Dm644 packaging/linux-snitch.sysusers "$root/usr/lib/sysusers.d/linux-snitch.conf"
install -Dm644 packaging/linux-snitch.modules "$root/usr/lib/modules-load.d/linux-snitch.conf"
{
  cat LICENSE
  printf '\n\nThe eBPF program, which is part of snitchd:\n\n'
  cat crates/daemon/bpf/LICENSE-MIT
  printf '\n\nlibgtk4-layer-shell, in /usr/lib/linux-snitch:\n\n'
  cat "$work/gtk4-layer-shell-$layer_shell/LICENSE"
} | install -Dm644 /dev/stdin "$root/usr/share/doc/linux-snitch/copyright"
.github/scripts/licenses.py | gzip -9n | install -Dm644 /dev/stdin "$root/usr/share/doc/linux-snitch/libraries.gz"
"$root/usr/bin/snitchctl" --version

mkdir -p out
out=$(realpath out)

name=linux-snitch-$version-$processor
mkdir "$work/$name"
cp -r "$root/usr" packaging/install.sh packaging/deb LICENSE README.md "$work/$name/"
tar -czf "$out/$name.tar.gz" --sort=name --owner=0 --group=0 -C "$work" "$name"

# Which packages have the libraries that the programs use.
mkdir -p "$work/debian" "$root/DEBIAN"
printf 'Source: linux-snitch\n\nPackage: linux-snitch\nArchitecture: any\n' > "$work/debian/control"
libraries=$(cd "$work" && dpkg-shlibdeps -O --ignore-missing-info -lroot/usr/lib/linux-snitch root/usr/bin/*)
cp packaging/deb/* "$root/DEBIAN/"
cat > "$root/DEBIAN/control" <<END
Package: linux-snitch
Version: $version
Architecture: $processor
Maintainer: abdulrahman1s <https://github.com/abdulrahman1s/linux-snitch/issues>
Section: net
Priority: optional
Homepage: https://github.com/abdulrahman1s/linux-snitch
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: ${libraries#shlibs:Depends=}, conntrack, nftables, polkitd, systemd
Description: Shows which programs connect to the internet, and asks before they do
 A service watches all connections and can hold them until they are allowed.
 The window shows them on a map, with rules, block lists and profiles.
END
dpkg-deb --root-owner-group --build "$root" "$out/$name.deb"

cd "$out"
for file in "$name.tar.gz" "$name.deb"; do sha256sum "$file" > "$file.sha256"; done
