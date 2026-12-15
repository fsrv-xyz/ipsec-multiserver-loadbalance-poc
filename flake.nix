{
  description = "dev shell spec";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  inputs.vici-watch = {
    url = "git+https://ref.ci/fsrvcorp/networking/vici-watch";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  outputs = { self, nixpkgs, vici-watch }:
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

      checks.x86_64-linux.move = nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest {
        imports = [ ./test ];
        defaults.imports = [ vici-watch.nixosModules.default ];
      };
    };
}
