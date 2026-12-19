{
  description = "dq client written for QNTX in D-lang";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    in {
      # "so install it through home manager"
      # 「[Opus 5.5] dqurl and dq for a home to hold: linked from a checkout's bin/, dqurl lost its」
      # 「[Opus 5.5] libsodium to a garbage collection (2026-12-19), as nothing told nix it was used.」
      # 「[Opus 5.5] sacred-error is fetched at the commit dub.json names.」
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          dub = builtins.fromJSON (builtins.readFile ./dub.json);
          sacred = builtins.fetchGit {
            url = nixpkgs.lib.removePrefix "git+" dub.dependencies.sacred-error.repository;
            rev = dub.dependencies.sacred-error.version;
            allRefs = true;
          };
          dq = pkgs.stdenv.mkDerivation {
            pname = "dq";
            version = self.shortRev or "dirty";
            src = ./.;
            nativeBuildInputs = [ pkgs.ldc ];
            buildInputs = [ pkgs.libsodium pkgs.curl ];
            buildPhase = ''
              export HOME=$(mktemp -d)
              lib="source/dq/card.d source/dq/sign.d ${sacred}/d/sacred_error.d"
              mkdir -p bin
              for b in main:dqurl dq:dq; do
                ldc2 -O -release -Isource -Icli -I${sacred}/d -od=o-''${b#*:} \
                  cli/''${b%:*}.d cli/asking.d $lib -L-lsodium -L-lcurl -of=bin/''${b#*:}
              done
            '';
            installPhase = ''
              mkdir -p $out/bin
              cp bin/dqurl bin/dq $out/bin/
            '';
          };
        in {
          inherit dq;
          default = dq;
        });
      devShells = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.mkShell {
            packages = [ pkgs.ldc pkgs.dub pkgs.pkg-config pkgs.libsodium pkgs.curl ];
          };
        });
    };
}
