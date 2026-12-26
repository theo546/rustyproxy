{
  description = "TCP/UDP game proxy: a public edge forwards traffic to private agents over WireGuard links";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";
    # Nightly Rust for Miri, which nixpkgs does not package.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor = system: nixpkgs.legacyPackages.${system};
    in
    {
      packages = forAllSystems (system: {
        default = (pkgsFor system).callPackage ./nix/package.nix { };
      });

      nixosModules.default = ./nix/module.nix;

      checks = forAllSystems (system: {
        # The package's tests, including those its build skips.
        tests = self.packages.${system}.default.overrideAttrs { checkFlags = [ ]; };
        vm = import ./nix/test.nix {
          pkgs = pkgsFor system;
          module = self.nixosModules.default;
        };
      });

      devShells = forAllSystems (system: {
        default =
          let
            pkgs = pkgsFor system;
          in
          pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.clippy
              pkgs.rustc
              pkgs.rustfmt
            ];
          };

        # `cargo miri test --bin rustyproxy`, see the README.
        miri =
          let
            pkgs = import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            };
          in
          pkgs.mkShell {
            packages = [
              (pkgs.rust-bin.selectLatestNightlyWith (
                toolchain:
                toolchain.minimal.override {
                  extensions = [
                    "miri"
                    "rust-src"
                  ];
                }
              ))
            ];
          };
      });

      formatter = forAllSystems (system: (pkgsFor system).nixfmt-tree);
    };
}
