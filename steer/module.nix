# services.steer: marks the IKE and ESP packets that come in on a link for the routing table of the VPN concentrator
# that is to get them (steer.c), and takes the SPIs the concentrators' spis report.
{ config, lib, pkgs, utils, ... }:
let
  cfg = config.services.steer;
  steer = pkgs.callPackage ./package.nix { };
  device = "sys-subsystem-net-devices-${utils.escapeSystemdPath cfg.interface}.device";
  rules = op: suffix: lib.concatMapStrings (table: lib.concatMapStrings (family: ''
    ip -${family} rule ${op} fwmark ${toString table} lookup ${toString table}${suffix}
  '') [ "4" "6" ]) cfg.tables;
  cleanup = ''
    bpftool net detach tcx_ingress dev ${cfg.interface} 2>/dev/null || true
    rm -f /sys/fs/bpf/steer
  '' + rules "del" " 2>/dev/null || true";
in
{
  options.services.steer = {
    interface = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "The link the clients' packets come in on.";
    };
    tables = lib.mkOption {
      type = lib.types.listOf lib.types.ints.positive;
      default = [ ];
      description = "The marks of the concentrators, each sending packets to the routing table of the same number.";
    };
    labels = lib.mkOption {
      type = lib.types.attrsOf lib.types.ints.positive;
      default = { };
      example = { "1" = 101; };
      description = ''
        The mark per label, from 0 to 15: the top four bits of the IKE and ESP SPIs a concentrator chooses
        (charon.spi_label, spi_min).
      '';
    };
    port = lib.mkOption {
      type = lib.types.port;
      default = 4711;
      description = "The TCP port the concentrators' spis report to.";
    };
  };

  config = lib.mkIf (cfg.interface != null) {
    environment.systemPackages = [ pkgs.bpftools ];

    systemd.services.steer = {
      wantedBy = [ "multi-user.target" ];
      bindsTo = [ device ];
      after = [ device ];
      path = [ pkgs.bpftools pkgs.iproute2 ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
      # Before as well as after: a stop with the link gone leaves the pin behind.
      preStop = cleanup;
      script = cleanup + ''
        bpftool prog load ${steer} /sys/fs/bpf/steer
        bpftool net attach tcx_ingress pinned /sys/fs/bpf/steer dev ${cfg.interface}
      '' + lib.concatStrings (lib.mapAttrsToList (label: mark: ''
        bpftool map update pinned /sys/fs/bpf/steer_vpnks key ${label} 0 0 0 \
          value hex $(printf %08x ${toString mark} | sed 's/\(..\)\(..\)\(..\)\(..\)/\4 \3 \2 \1/')
      '') cfg.labels) + rules "add" "";
    };

    # A connection per concentrator, whose spis sends a line for each SPI that comes or goes.
    systemd.sockets.steer-sas = {
      wantedBy = [ "sockets.target" ];
      listenStreams = [ (toString cfg.port) ];
      socketConfig.Accept = true;
    };
    systemd.services."steer-sas@" = {
      requires = [ "steer.service" ];
      after = [ "steer.service" ];
      path = [ pkgs.bpftools ];
      serviceConfig = { StandardInput = "socket"; StandardOutput = "journal"; StandardError = "journal"; };
      script = ''
        bytes() { echo "$1" | sed "s/../& /g"; }
        while read -r op key value; do
          sa="pinned /sys/fs/bpf/steer_sas key hex $(bytes "$key")"
          if [ "$op" = update ]; then
            bpftool map update $sa value hex $(bytes "$value")
          # Not once another concentrator, which the SA was handed over to, has reported it.
          elif bpftool -j map lookup $sa | grep -qF "\"value\":[$(echo "$value" | sed 's/../"0x&",/g; s/,$//')]"; then
            bpftool map delete $sa
          fi
        done
      '';
    };
  };
}
