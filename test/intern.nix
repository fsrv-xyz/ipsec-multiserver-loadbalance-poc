# The internal network: routes each client's addresses to the VPNK that announces them, and serves the clients' pings
# and TCP connection.
{ lib, pkgs, ... }:
{
  virtualisation.interfaces.vpnks.vlan = 3;
  networking.interfaces.vpnks = {
    ipv6.addresses = [ { address = "2001:db8:3::1"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.3.1"; prefixLength = 24; } ];
  };
  environment.systemPackages = [ pkgs.socat pkgs.iperf3 ];
  # A router, which takes no ICMP redirects: a VPNK that hands an SA over sends what still reaches it for the client on
  # to the target, the way it came, and would redirect intern there.
  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 1;
    "net.ipv6.conf.all.forwarding" = 1;
    "net.ipv4.conf.all.accept_redirects" = 0;
  };
  services.bird = {
    enable = true;
    config = ''
      router id 10.0.0.100;

      protocol device {}

      protocol kernel { ipv6 { import none; export all; }; }
      protocol kernel { ipv4 { import none; export all; }; }

      template bgp vpnk { local as 65000; }
    '' + lib.concatMapStrings (n: ''
      protocol bgp vpnk${n} from vpnk { neighbor 2001:db8:3::1${n} as 65001; ipv6 { import all; export none; }; }
      protocol bgp vpnk${n}_v4 from vpnk { neighbor 10.0.3.1${n} as 65001; ipv4 { import all; export none; }; }
    '') [ "1" "2" "3" ];
  };
}
