# The internal network: routes each client's address to the VPNK that announces it, and serves the clients' pings and
# TCP connection.
{ pkgs, ... }:
{
  virtualisation.interfaces.vpnks.vlan = 3;
  networking.interfaces.vpnks.ipv6.addresses = [ { address = "2001:db8:3::1"; prefixLength = 64; } ];
  environment.systemPackages = [ pkgs.socat ];
  services.bird = {
    enable = true;
    config = ''
      router id 10.0.0.100;

      protocol device {}

      protocol kernel {
        ipv6 { import none; export all; };
      }

      template bgp vpnk {
        local as 65000;
        ipv6 { import all; export none; };
      }

      protocol bgp vpnk1 from vpnk { neighbor 2001:db8:3::11 as 65001; }
      protocol bgp vpnk2 from vpnk { neighbor 2001:db8:3::12 as 65001; }
      protocol bgp vpnk3 from vpnk { neighbor 2001:db8:3::13 as 65001; }
    '';
  };
}
