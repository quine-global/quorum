{
  # quorum.exe, built reproducibly from Linux (charter M4): anyone running
  # `nix build .#windows` at the same commit should get the same bytes.
  #
  # Toolchain: the official Rust release with the Windows target's standard
  # library (fenix, pinned by flake.lock), linked by zig through
  # cargo-zigbuild: no mingw GCC or Windows rustc to build from source.
  # Crates come from Cargo.lock, vendored; the build runs offline.
  description = "quorum: trust a file when enough rebuilders you chose reproduced it";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, fenix }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system:
        f nixpkgs.legacyPackages.${system} fenix.packages.${system});
    in
    {
      packages = forAll (pkgs: fx:
        let
          target = "x86_64-pc-windows-gnu";
          toolchain = fx.combine [
            fx.stable.rustc
            fx.stable.cargo
            fx.targets.${target}.stable.rust-std
          ];
          vendor = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ];
          };
        in
        rec {
          windows = pkgs.stdenv.mkDerivation {
            pname = "quorum-windows";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            inherit src;
            nativeBuildInputs = [ toolchain pkgs.zig_0_16 pkgs.cargo-zigbuild ];
            dontConfigure = true;
            buildPhase = ''
              export HOME=$TMPDIR CARGO_HOME=$TMPDIR/cargo XDG_CACHE_HOME=$TMPDIR/cache
              export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-global ZIG_LOCAL_CACHE_DIR=$TMPDIR/zig-local
              # windows-sys makes import libraries with dlltool: zig's (LLVM's).
              mkdir -p $TMPDIR/bin
              printf '#!/bin/sh\nexec zig dlltool "$@"\n' > $TMPDIR/bin/x86_64-w64-mingw32-dlltool
              chmod +x $TMPDIR/bin/x86_64-w64-mingw32-dlltool
              export PATH=$TMPDIR/bin:$PATH
              # Rust's std links Windows' synchronization library, which zig doesn't
              # ship: an import library for the DLL that has the functions std uses.
              mkdir -p $TMPDIR/lib
              printf 'LIBRARY api-ms-win-core-synch-l1-2-0.dll\nEXPORTS\nWaitOnAddress\nWakeByAddressAll\nWakeByAddressSingle\n' > $TMPDIR/synchronization.def
              zig dlltool -m i386:x86-64 -d $TMPDIR/synchronization.def -l $TMPDIR/lib/libsynchronization.a
              mkdir -p .cargo
              cat > .cargo/config.toml <<EOF
              [source.crates-io]
              replace-with = "vendored"
              [source.vendored]
              directory = "${vendor}"
              EOF
              # No build-machine paths in the binary.
              export RUSTFLAGS="-L native=$TMPDIR/lib --remap-path-prefix=$PWD=/quorum --remap-path-prefix=${vendor}=/vendor --remap-path-prefix=${toolchain}=/rust --remap-path-prefix=$TMPDIR=/tmp"
              cargo zigbuild --release --frozen --offline --target ${target}
            '';
            installPhase = ''
              install -Dm755 target/${target}/release/quorum.exe $out/bin/quorum.exe
              sha256sum $out/bin/quorum.exe | cut -d' ' -f1 > $out/quorum.exe.sha256
            '';
            dontStrip = true; # the release profile strips; Linux tools would corrupt a PE
            dontFixup = true;
          };
          default = windows;
        });
    };
}
