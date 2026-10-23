{ lib, rustPlatform }:

let
  manifest = (lib.importTOML ../Cargo.toml).package;
in
rustPlatform.buildRustPackage {
  pname = manifest.name;
  inherit (manifest) version;

  src = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../tests
      ../bench
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  meta = {
    inherit (manifest) description;
    license = lib.licenses.agpl3Only;
    mainProgram = "rustyproxy";
    platforms = lib.platforms.linux;
  };
}
