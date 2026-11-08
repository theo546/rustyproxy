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
  # These need idle CPUs to get the agent busy enough to hand flows over, and would
  # fail the build of a busy host. The flake's `tests` check runs them.
  checkFlags = [
    "--skip=udp_hands_flows_over_when_busy"
    "--skip=udp_replies_handed_over_stay_bounded"
  ];

  meta = {
    inherit (manifest) description;
    license = lib.licenses.agpl3Only;
    mainProgram = "rustyproxy";
    platforms = lib.platforms.linux;
  };
}
