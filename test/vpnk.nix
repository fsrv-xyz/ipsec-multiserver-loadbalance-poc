# A VPN concentrator between the router (outside) and the internal network (inside). Each holds the service addresses
# the clients connect to; the router decides per client which one gets its packets, and spis tells it which SAs are
# here. updown writes the clients' addresses into table 100, BIRD announces them to intern.
{ n, psk, service, clients }:
{ lib, pkgs, ... }:
let
  updown = pkgs.writeShellScript "updown" ''
    case "$PLUTO_VERB" in
      up-client*) ${pkgs.iproute2}/bin/ip route replace "$PLUTO_PEER_CLIENT" dev lo table 100 ;;
      down-client*) ${pkgs.iproute2}/bin/ip route del "$PLUTO_PEER_CLIENT" dev lo table 100 ;;
    esac
  '';
in
{
  virtualisation.interfaces = { outside.vlan = 2; inside.vlan = 3; };
  networking.interfaces.lo = {
    ipv6.addresses = [ { address = service.v6; prefixLength = 128; } ];
    ipv4.addresses = [ { address = service.v4; prefixLength = 32; } ];
  };
  networking.interfaces.outside = {
    ipv6.addresses = [ { address = "2001:db8:2::1${toString n}"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.2.1${toString n}"; prefixLength = 24; } ];
  };
  networking.interfaces.inside = {
    ipv6.addresses = [ { address = "2001:db8:3::1${toString n}"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.3.1${toString n}"; prefixLength = 24; } ];
  };
  # charon takes a path's own address for valid only as the route's source or on its outgoing link: without it, MOBIKE
  # moves the SA from the service address to the outside one.
  networking.defaultGateway6 = { address = "2001:db8:2::1"; interface = "outside"; source = service.v6; };
  networking.defaultGateway = { address = "10.0.2.1"; interface = "outside"; source = service.v4; };
  boot.kernel.sysctl = { "net.ipv6.conf.all.forwarding" = 1; "net.ipv4.ip_forward" = 1; };

  environment.systemPackages = [ pkgs.strongswan ];
  services.strongswan-swanctl = {
    enable = true;
    # Its own range of inbound ESP SPIs, by which the router's map tells the VPNKs apart. strongSwan reads the bounds
    # as signed 32-bit numbers and falls back to its default for larger ones, such as 0xc1000000.
    strongswan.extraConfig = ''
      charon {
        spi_min = 0x${toString n}0000000
        spi_max = 0x${toString n}fffffff
      }
    '';
    # A connection and a pool of one address per family and client identity, the same on every VPNK: a pool hands out
    # its next free address, not the one asked for.
    swanctl = {
      connections = lib.mapAttrs (name: _: {
        pools = [ "${name}-v6" "${name}-v4" ];
        # The client expects the same identity whichever VPNK it reaches.
        local.psk = { auth = "psk"; id = "vpn.test"; };
        remote.psk = { auth = "psk"; id = name; };
        # Exchanges of the VPNK's own, under way when it hands the SA over.
        dpd_delay = "2s";
        children.${name} = { local_ts = [ "::/0" "0.0.0.0/0" ]; updown = "${updown}"; };
      }) clients;
      pools = lib.concatMapAttrs (name: client: {
        "${name}-v6".addrs = "${client.vip.v6}/128";
        "${name}-v4".addrs = "${client.vip.v4}/32";
      }) clients;
      secrets.ike = lib.mapAttrs (name: _: psk name) clients;
    };
  };

  services.spis = { router = "[2001:db8:2::1]:4711"; mark = 100 + n; };
  services.handover = { enable = true; listen = "[2001:db8:3::1${toString n}]:4712"; };
  # Only the other VPNKs: a client reaches the inside addresses through its tunnel too.
  networking.nftables = {
    enable = true;
    tables.handover = {
      family = "inet";
      content = ''
        chain input {
          type filter hook input priority filter;
          tcp dport 4712 ip6 saddr != 2001:db8:3::/64 drop
          tcp dport 4712 meta nfproto ipv4 drop
        }
      '';
    };
  };

  services.bird = {
    enable = true;
    config = ''
      router id 10.0.0.${toString n};

      protocol device {}

      protocol kernel { kernel table 100; learn; scan time 5; ipv6 { import all; export none; }; }
      protocol kernel { kernel table 100; learn; scan time 5; ipv4 { import all; export none; }; }

      protocol bgp intern {
        local as 65001;
        neighbor 2001:db8:3::1 as 65000;
        ipv6 { import none; export where source = RTS_INHERIT; };
      }

      protocol bgp intern_v4 {
        local as 65001;
        neighbor 10.0.3.1 as 65000;
        ipv4 { import none; export where source = RTS_INHERIT; };
      }
    '';
  };
}
