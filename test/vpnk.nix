# A VPN concentrator between the router (outside) and the internal network (inside). Each holds the service address the
# client connects to, and the active one announces it to the router. vici-watch writes the client's address into table
# 100, BIRD announces it to intern.
{ n, active, psk, service, vip }:
{ pkgs, ... }:
{
  virtualisation.interfaces = { outside.vlan = 2; inside.vlan = 3; };
  networking.interfaces.lo.ipv6.addresses = [ { address = service; prefixLength = 128; } ];
  networking.interfaces.outside.ipv6.addresses = [ { address = "2001:db8:2::1${toString n}"; prefixLength = 64; } ];
  networking.interfaces.inside.ipv6.addresses = [ { address = "2001:db8:3::1${toString n}"; prefixLength = 64; } ];
  # charon takes a path's own address for valid only as the route's source or on its outgoing link: without it, MOBIKE
  # moves the SA from the service address to the outside one.
  networking.defaultGateway6 = { address = "2001:db8:2::1"; interface = "outside"; source = service; };
  boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;

  environment.systemPackages = [ pkgs.strongswan ];
  services.strongswan-swanctl = {
    enable = true;
    swanctl = {
      connections.client = {
        pools = [ "client" ];
        # The client expects the same identity whichever VPNK holds the service address.
        local.psk = { auth = "psk"; id = "vpn.test"; };
        remote.psk = { auth = "psk"; id = "client"; };
        children.client.local_ts = [ "::/0" ];
      };
      # A pool of one per client identity, the same on every VPNK: a pool hands out its next free address, not the one
      # asked for.
      pools.client.addrs = "${vip}/128";
      secrets.ike.client = psk;
    };
  };

  services.vici-watch = { enable = true; table = 100; };
  services.bird = {
    enable = true;
    config = ''
      router id 10.0.0.${toString n};

      protocol device {}

      protocol kernel clients {
        kernel table 100;
        learn;
        scan time 5;
        ipv6 { import all; export none; };
      }

      protocol static service {
        disabled ${if active then "no" else "yes"};
        ipv6;
        route ${service}/128 blackhole;
      }

      protocol bgp router {
        local as 65001;
        neighbor 2001:db8:2::1 as 65100;
        ipv6 { import none; export where proto = "service"; };
      }

      protocol bgp intern {
        local as 65001;
        neighbor 2001:db8:3::1 as 65000;
        ipv6 { import none; export where source = RTS_INHERIT; };
      }
    '';
  };
}
