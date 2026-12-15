# A VPN concentrator between the router (outside) and the internal network (inside). Each holds the service address the
# clients connect to; the router decides per client which one gets its packets. vici-watch writes the clients'
# addresses into table 100, BIRD announces them to intern.
{ n, psk, service, clients }:
{ lib, pkgs, ... }:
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
    # A connection and a pool of one per client identity, the same on every VPNK: a pool hands out its next free
    # address, not the one asked for.
    swanctl = {
      connections = lib.mapAttrs (name: _: {
        pools = [ name ];
        # The client expects the same identity whichever VPNK it reaches.
        local.psk = { auth = "psk"; id = "vpn.test"; };
        remote.psk = { auth = "psk"; id = name; };
        children.${name}.local_ts = [ "::/0" ];
      }) clients;
      pools = lib.mapAttrs (_: client: { addrs = "${client.vip}/128"; }) clients;
      secrets.ike = lib.mapAttrs (name: _: psk name) clients;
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

      protocol bgp intern {
        local as 65001;
        neighbor 2001:db8:3::1 as 65000;
        ipv6 { import none; export where source = RTS_INHERIT; };
      }
    '';
  };
}
