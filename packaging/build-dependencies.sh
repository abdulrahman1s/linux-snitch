#!/usr/bin/env bash
# What pack.sh needs on Ubuntu 24.04, as root. Rust comes from rustup.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  build-essential ca-certificates clang curl dpkg-dev libadwaita-1-dev libelf-dev libgtk-4-dev \
  libwayland-dev meson ninja-build patchelf pkg-config wayland-protocols zlib1g-dev
