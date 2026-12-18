{
  description = "dev shell spec";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems(system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell{
          packages = with pkgs; [
            gnumake
          ];
        };
      });

      nixosModules.default.imports = [ ./steer/module.nix ./spis/module.nix ./handover/module.nix ];

      checks.x86_64-linux = nixpkgs.lib.mapAttrs (_: test:
        nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest {
          imports = [ test ];
          defaults.imports = [ self.nixosModules.default ];
        }) {
          move = import ./test/move.nix { };
          move-prod = import ./test/move.nix { prod = true; };
          faults = import ./test/faults.nix { };
          faults-prod = import ./test/faults.nix { prod = true; };
          route = ./test/route.nix;
          scale = ./test/scale.nix;
        };
    };
}
