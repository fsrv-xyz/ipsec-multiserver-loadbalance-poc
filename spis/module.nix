# services.spis: tells the router's steer which SAs this VPN concentrator holds.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.spis;
  spis = pkgs.callPackage ./package.nix { };
in
{
  options.services.spis = {
    router = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "[2001:db8:2::1]:4711";
      description = "host:port the router's steer takes the reports on.";
    };
    mark = lib.mkOption {
      type = lib.types.ints.positive;
      description = "The mark that sends packets to this concentrator.";
    };
  };

  config = lib.mkIf (cfg.router != null) {
    systemd.services.spis = {
      wantedBy = [ "multi-user.target" ];
      after = [ "strongswan-swanctl.service" ];
      # It starts over, from a full list, when charon or the router goes away, however often.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${spis}/bin/spis -router ${cfg.router} -mark ${toString cfg.mark}";
        Restart = "always";
        RestartSec = 1;
      };
    };
  };
}
