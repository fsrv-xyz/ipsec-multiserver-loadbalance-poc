# services.handover: moves a client's IKE SA, with its CHILD SAs, from this VPN concentrator to another without the
# client noticing (main.go), by charon's ha plugin, patched to hand over single IKE SAs.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.handover;
  handover = pkgs.callPackage ./package.nix { };
  # The ha plugin's socket and handover's, each on port 4510.
  charon = "127.0.0.1";
  own = "127.0.0.2";
in
{
  options.services.handover = {
    enable = lib.mkEnableOption "handing over IKE SAs to other concentrators";
    listen = lib.mkOption {
      type = lib.types.str;
      example = "[2001:db8:3::11]:4712";
      description = ''
        host:port the other concentrators' handover pass IKE SAs to. Whoever reaches it can install SAs: keep it to
        them, also against clients, which reach the concentrators' inside addresses through their tunnels.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ handover ];

    services.strongswan-swanctl.package = pkgs.strongswan.overrideAttrs (old: {
      patches = old.patches ++ [ ./strongswan.patch ];
      configureFlags = old.configureFlags ++ [ "--enable-ha" ];
    });
    # Merged into the host's strongswan.conf. No heartbeat, no segments: handover alone decides which node is active
    # for an IKE SA.
    environment.etc."strongswan.conf".text = lib.mkAfter ''
      charon {
        plugins {
          ha {
            local = ${charon}
            remote = ${own}
            monitor = no
            resync = no
          }
        }
      }
    '';

    # Before charon, to record every SA from its start. The socket keeps what the plugin sends while handover restarts:
    # the plugin sends nothing twice.
    systemd.sockets.handover = {
      wantedBy = [ "sockets.target" "strongswan-swanctl.service" ];
      before = [ "strongswan-swanctl.service" ];
      listenDatagrams = [ "${own}:4510" ];
      # What charon sends while handover restarts waits here: the default, 208 KiB, holds a few hundred messages.
      socketConfig.ReceiveBuffer = "64M";
    };
    systemd.services.handover = {
      wantedBy = [ "multi-user.target" "strongswan-swanctl.service" ];
      requires = [ "handover.socket" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" "handover.socket" ];
      before = [ "strongswan-swanctl.service" ];
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${handover}/bin/handover -charon ${charon}:4510 -listen ${cfg.listen}";
        Restart = "always";
        RestartSec = 1;
        # Its records, kept across its restarts: they hold while charon runs.
        RuntimeDirectory = "handover";
        RuntimeDirectoryPreserve = true;
      };
    };
  };
}
