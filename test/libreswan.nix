# A client running libreswan instead of strongSwan: IKEv2 to the service address over IPv4, all its IPv4 traffic
# through the tunnel, from the address a VPNK assigns.
{ name, lan, address, service, prod, ... }:
{ pkgs, ... }:
{
  virtualisation.interfaces.uplink.vlan = lan;
  networking.interfaces.uplink = {
    ipv6.addresses = [ { address = address.v6; prefixLength = 64; } ];
    ipv4.addresses = [ { address = address.v4; prefixLength = 24; } ];
  };
  networking.defaultGateway6 = { address = "2001:db8:${toString lan}::1"; interface = "uplink"; };
  networking.defaultGateway = { address = "10.0.${toString lan}.1"; interface = "uplink"; };
  services.libreswan = {
    enable = true;
    connections.vpn = ''
      authby=secret
      left=%defaultroute
      leftid=@${name}
      leftsubnet=0.0.0.0/0
      leftmodecfgclient=yes
      right=${service.v4}
      rightid=@vpn.test
      rightsubnet=0.0.0.0/0
      narrowing=yes
      dpddelay=2
      auto=start
    '' + pkgs.lib.optionalString prod ''
      encapsulation=yes
      ike=aes256-sha2_256-dh19+dh20
      esp=aes256-sha2_256-dh19+dh20
    '';
  };
  environment.etc."ipsec.d/vpn.secrets".text = ''
    @${name} @vpn.test : PSK "move"
  '';
}
