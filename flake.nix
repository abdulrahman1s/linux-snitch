{
  description = "Shows which programs connect to the internet, and asks before they do";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      eachSystem =
        make:
        lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
        ] (system: make nixpkgs.legacyPackages.${system});
      package = pkgs: self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      tests =
        pkgs:
        import ./nix/tests {
          inherit pkgs;
          module = self.nixosModules.default;
          package = package pkgs;
        };
    in
    {
      nixosModules.default = import ./nix/module.nix { inherit self; };

      packages = eachSystem (pkgs: {
        default = pkgs.callPackage ./nix/package.nix { };
        benchmark = (tests pkgs).benchmark;
        # A virtual machine for the programs of `cargo build`: nix run .#vm
        vm = import ./nix/vm.nix {
          inherit nixpkgs pkgs;
          module = self.nixosModules.default;
        };
      });

      devShells = eachSystem (pkgs: {
        default = pkgs.mkShell {
          nativeBuildInputs = with pkgs; [
            pkg-config
            llvmPackages.clang-unwrapped
            glib
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            actionlint
            nixfmt-tree
          ];
          buildInputs = with pkgs; [
            gtk4
            libadwaita
            gtk4-layer-shell
            elfutils
            zlib
            libbpf
          ];
          RUST_SRC_PATH = pkgs.rustPlatform.rustLibSrc;
          # The linker of Rust leaves out where these are, and the build script of snitchd needs them.
          LD_LIBRARY_PATH = lib.makeLibraryPath [
            pkgs.elfutils
            pkgs.zlib
          ];
          hardeningDisable = [ "all" ];
        };
      });

      # Virtual machines, all but the first. CI runs each as a job (check.yml).
      checks = eachSystem (
        pkgs:
        {
          # With the unit tests.
          package = package pkgs;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 (removeAttrs (tests pkgs) [ "benchmark" ])
      );

      formatter = eachSystem (pkgs: pkgs.nixfmt-tree);
    };
}
