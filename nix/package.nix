{
  lib,
  aws-lc,
  callPackage,
  elfutils,
  glib,
  gtk4,
  gtk4-layer-shell,
  libadwaita,
  llvmPackages,
  pkg-config,
  sqlite,
  wrapGAppsHook4,
  zlib,
}:

callPackage ./libraries.nix { } {
  pname = "linux-snitch";
  inherit ((lib.importTOML ../Cargo.toml).workspace.package) version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../locales
      # Only copied.
      ../catalog.toml
      ../linux-snitch
      ../packaging/install-data.sh
      ../packaging/io.github.abdulrahman1s.LinuxSnitch.policy
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    glib # glib-compile-resources
    llvmPackages.clang-unwrapped # for the eBPF program: the wrapper adds options for other processors
    pkg-config
    wrapGAppsHook4
  ];
  buildInputs = [
    aws-lc # TLS, for the updates of block lists. nixpkgs wants it from the system
    elfutils
    gtk4
    gtk4-layer-shell
    libadwaita
    sqlite
    zlib
  ];

  postInstall = ''
    bash packaging/install-data.sh "$out"
  '';
  # Only the window needs what GTK looks for.
  dontWrapGApps = true;
  preFixup = ''
    wrapGApp "$out/bin/linux-snitch"
  '';

  meta = {
    description = "Shows which programs connect to the internet, and asks before they do";
    homepage = "https://github.com/abdulrahman1s/linux-snitch";
    license = [
      lib.licenses.agpl3Only
      lib.licenses.mit # the eBPF program, which has both
      lib.licenses.gpl2Only
    ];
    mainProgram = "linux-snitch";
    platforms = lib.platforms.linux;
  };
}
