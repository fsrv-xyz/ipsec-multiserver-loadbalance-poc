# A client: IKEv2 to the service address, all its traffic through the tunnel, from the address a VPNK assigns. On the
# router's link to the clients, or behind the NAT.
{ name, address, nat ? false, service, psk, ... }:
{ pkgs, ... }:
{
  virtualisation.interfaces.uplink.vlan = if nat then 5 else 1;
  networking.interfaces.uplink.ipv6.addresses = [ { inherit address; prefixLength = 64; } ];
  networking.defaultGateway6 = { address = if nat then "2001:db8:5::1" else "2001:db8:1::1"; interface = "uplink"; };
  environment.systemPackages = [ pkgs.strongswan pkgs.socat ];
  services.strongswan-swanctl = {
    enable = true;
    swanctl = {
      connections.vpn = {
        remote_addrs = [ service ];
        vips = [ "::" ];
        local.psk = { auth = "psk"; id = name; };
        remote.psk = { auth = "psk"; id = "vpn.test"; };
        # Connect again at once when the VPNK deletes the SA.
        children.vpn = { remote_ts = [ "::/0" ]; close_action = "start"; };
      };
      secrets.ike.vpn = psk name;
    };
  };
}
