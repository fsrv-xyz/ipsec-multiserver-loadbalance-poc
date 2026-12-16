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

      checks.x86_64-linux = nixpkgs.lib.genAttrs [ "move" "faults" ] (test:
        nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest {
          imports = [ ./test/${test}.nix ];
          defaults.imports = [ self.nixosModules.default ];
        });
    };
}
