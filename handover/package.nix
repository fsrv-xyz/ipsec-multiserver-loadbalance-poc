{ lib, buildGoModule }:
buildGoModule {
  pname = "handover";
  version = "0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.fileFilter (file: lib.hasSuffix ".go" file.name || file.name == "go.mod" || file.name == "go.sum") ./.;
  };
  vendorHash = "sha256-anwOET7UZJLb0txKWLvqQsvFp0za10f+1Ur6lypHiI0=";
  env.CGO_ENABLED = 0;
}
