# The router between the clients and the VPNKs, steering each client's packets to the VPNK that is to get them.
{ service }:
{
  virtualisation.interfaces = { clients.vlan = 1; vpnks.vlan = 2; };
  networking.interfaces.clients.ipv6.addresses = [ { address = "2001:db8:1::1"; prefixLength = 64; } ];
  networking.interfaces.vpnks.ipv6 = {
    addresses = [ { address = "2001:db8:2::1"; prefixLength = 64; } ];
    # The service address is at vpnk1, and at vpnk<n> for the packets steer marks 10<n>.
    routes = [ { address = service; prefixLength = 128; via = "2001:db8:2::11"; } ] ++ map (n: {
      address = service;
      prefixLength = 128;
      via = "2001:db8:2::1${n}";
      options.table = "10${n}";
    }) [ "1" "2" "3" ];
  };
  boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;

  # Clients reach the VPNKs at the service address only: MOBIKE would otherwise fall back to the addresses the VPNKs
  # advertise, past steer.
  networking.nftables = {
    enable = true;
    tables.vpnks = {
      family = "ip6";
      content = ''
        chain forward {
          type filter hook forward priority filter;
          iifname "clients" ip6 daddr 2001:db8:2::/64 drop
        }
      '';
    };
  };

  services.steer = { interface = "clients"; tables = [ 101 102 103 ]; };
}
