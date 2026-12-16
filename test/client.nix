# A client: IKEv2 to the service address over IPv6 or IPv4, all its traffic of both families through the tunnel, from
# the addresses a VPNK assigns. On the router's link to the clients, or behind the NAT.
{ name, lan, address, outer, service, psk, ... }:
{ pkgs, ... }:
{
  virtualisation.interfaces.uplink.vlan = lan;
  networking.interfaces.uplink = {
    ipv6.addresses = [ { address = address.v6; prefixLength = 64; } ];
    ipv4.addresses = [ { address = address.v4; prefixLength = 24; } ];
  };
  networking.defaultGateway6 = { address = "2001:db8:${toString lan}::1"; interface = "uplink"; };
  networking.defaultGateway = { address = "10.0.${toString lan}.1"; interface = "uplink"; };
  environment.systemPackages = [ pkgs.strongswan pkgs.socat pkgs.iperf3 ];
  services.strongswan-swanctl = {
    enable = true;
    swanctl = {
      connections.vpn = {
        remote_addrs = [ service.${outer} ];
        vips = [ "::" "0.0.0.0" ];
        dpd_delay = "2s";
        local.psk = { auth = "psk"; id = name; };
        remote.psk = { auth = "psk"; id = "vpn.test"; };
        # Connect again at once when the VPNK deletes the SA.
        children.vpn = { remote_ts = [ "::/0" "0.0.0.0/0" ]; close_action = "start"; };
      };
      secrets.ike.vpn = psk name;
    };
  };
}
