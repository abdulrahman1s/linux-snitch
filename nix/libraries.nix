# buildRustPackage in two steps: the libraries of Cargo.lock are compiled on their
# own, so a change of the program does not compile them again, also not in CI
# (.github/actions/package).
{
  lib,
  rustPlatform,
  runCommandLocal,
}:
package:

let
  # Every release changes the version, which the libraries do not need.
  inherit ((lib.importTOML ../Cargo.toml).workspace.package) version;
  members = map (folder: (lib.importTOML ../crates/${folder}/Cargo.toml).package.name) folders;
  folders = lib.attrNames (
    lib.filterAttrs (_: type: type == "directory") (builtins.readDir ../crates)
  );
  manifest = builtins.replaceStrings [ "\nversion = \"${version}\"" ] [ "\nversion = \"0.0.0\"" ] (
    builtins.readFile ../Cargo.toml
  );
  lock =
    builtins.replaceStrings (map (name: "name = \"${name}\"\nversion = \"${version}\"") members)
      (map (name: "name = \"${name}\"\nversion = \"0.0.0\"") members)
      (builtins.readFile ../Cargo.lock);

  libraries = rustPlatform.buildRustPackage (
    package
    // {
      pname = "${package.pname}-libraries";
      version = "0";
      # Empty programs that use the same ones, in folders of the same names.
      src =
        runCommandLocal "source"
          {
            inherit manifest lock;
            passAsFile = [
              "manifest"
              "lock"
            ];
          }
          ''
            mkdir -p "$out"
            cp "$manifestPath" "$out/Cargo.toml"
            cp "$lockPath" "$out/Cargo.lock"
            ${lib.concatMapStrings (folder: ''
              mkdir -p "$out/crates/${folder}/src"
              cp ${../crates/${folder}/Cargo.toml} "$out/crates/${folder}/Cargo.toml"
              touch "$out/crates/${folder}/src/lib.rs"
              ${lib.optionalString (builtins.pathExists ../crates/${folder}/src/main.rs) ''
                echo 'fn main() {}' > "$out/crates/${folder}/src/main.rs"
              ''}
              ${lib.optionalString (builtins.pathExists ../crates/${folder}/build.rs) ''
                echo 'fn main() {}' > "$out/crates/${folder}/build.rs"
              ''}
            '') folders}
          '';
      cargoLock.lockFileContents = lock;
      installPhase = ''
        find target \( ${
          lib.concatMapStringsSep " -o " (
            name:
            let
              file = builtins.replaceStrings [ "-" ] [ "_" ] name;
            in
            "-name '${name}*' -o -name '${file}*' -o -name 'lib${file}*'"
          ) members
        } \) -prune -exec rm -r {} +
        tar -czf "$out" target
      '';
      postInstall = "";
      preFixup = "";
      dontFixup = true;
    }
  );
in
rustPlatform.buildRustPackage (
  package
  // {
    # Cargo compiles again what is older than its source, which was copied just now.
    preBuild = ''
      tar -xzf ${libraries}
      touch unpacked
      find target -exec touch -hr unpacked {} +
      rm unpacked
    '';
    passthru = { inherit libraries; };
  }
)
