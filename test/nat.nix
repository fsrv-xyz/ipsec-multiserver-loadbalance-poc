# The NAT in front of client2 and client3: they share its address on the router's link to the clients.
{ address }:
{
  virtualisation.interfaces = { inside.vlan = 5; outside.vlan = 1; };
  networking.interfaces.inside.ipv6.addresses = [ { address = "2001:db8:5::1"; prefixLength = 64; } ];
  networking.interfaces.outside.ipv6.addresses = [ { inherit address; prefixLength = 64; } ];
  networking.defaultGateway6 = { address = "2001:db8:1::1"; interface = "outside"; };
  boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
  networking.nftables = {
    enable = true;
    tables.nat = {
      family = "ip6";
      content = ''
        chain postrouting {
          type nat hook postrouting priority srcnat;
          oifname "outside" masquerade
        }
      '';
    };
  };
}
