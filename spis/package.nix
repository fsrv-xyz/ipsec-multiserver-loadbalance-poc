{ lib, buildGoModule }:
buildGoModule {
  pname = "spis";
  version = "0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [ ./go.mod ./go.sum ./main.go ];
  };
  vendorHash = "sha256-JbMNism9X9DIK2K+hH5q5Hu+Gez+mEqyx05F6vsC+3A=";
  env.CGO_ENABLED = 0;
}
