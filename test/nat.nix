# The NAT in front of client2 and client3: they share its addresses on the router's link to the clients.
{ address }:
{
  virtualisation.interfaces = { inside.vlan = 5; outside.vlan = 1; };
  networking.interfaces.inside = {
    ipv6.addresses = [ { address = "2001:db8:5::1"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.5.1"; prefixLength = 24; } ];
  };
  networking.interfaces.outside = {
    ipv6.addresses = [ { address = address.v6; prefixLength = 64; } ];
    ipv4.addresses = [ { address = address.v4; prefixLength = 24; } ];
  };
  networking.defaultGateway6 = { address = "2001:db8:1::1"; interface = "outside"; };
  networking.defaultGateway = { address = "10.0.1.1"; interface = "outside"; };
  boot.kernel.sysctl = { "net.ipv6.conf.all.forwarding" = 1; "net.ipv4.ip_forward" = 1; };
  networking.nftables = {
    enable = true;
    tables.nat = {
      family = "inet";
      content = ''
        chain postrouting {
          type nat hook postrouting priority srcnat;
          oifname "outside" masquerade
        }
      '';
    };
  };
}
