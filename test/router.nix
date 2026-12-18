# The router between the clients and the VPNKs, steering each client's packets to the VPNK that is to get them.
{ service }:
let
  # The service address is at vpnk1, and at vpnk<n> for the packets steer marks 10<n>.
  routes = address: prefixLength: vpnks: [ { inherit address prefixLength; via = "${vpnks}1"; } ] ++ map (n: {
    inherit address prefixLength;
    via = "${vpnks}${n}";
    options.table = "10${n}";
  }) [ "1" "2" "3" ];
in
{
  virtualisation.interfaces = { clients.vlan = 1; vpnks.vlan = 2; };
  networking.interfaces.clients = {
    ipv6.addresses = [ { address = "2001:db8:1::1"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.1.1"; prefixLength = 24; } ];
  };
  networking.interfaces.vpnks = {
    ipv6.addresses = [ { address = "2001:db8:2::1"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.2.1"; prefixLength = 24; } ];
    ipv6.routes = routes service.v6 128 "2001:db8:2::1";
    ipv4.routes = routes service.v4 32 "10.0.2.1";
  };
  boot.kernel.sysctl = { "net.ipv6.conf.all.forwarding" = 1; "net.ipv4.ip_forward" = 1; };

  # Clients reach the VPNKs at the service address only: MOBIKE would otherwise fall back to the addresses the VPNKs
  # advertise, past steer.
  networking.nftables = {
    enable = true;
    tables.vpnks = {
      family = "inet";
      content = ''
        chain forward {
          type filter hook forward priority filter;
          iifname "clients" ip6 daddr 2001:db8:2::/64 drop
          iifname "clients" ip daddr 10.0.2.0/24 drop
        }
      '';
    };
  };

  services.steer = {
    interface = "clients";
    tables = [ 101 102 103 ];
    labels = { "1" = 101; "2" = 102; "3" = 103; };
  };
}
