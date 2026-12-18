# A client: IKEv2 to the service address over IPv6 or IPv4, all its traffic of both families through the tunnel, from
# the addresses a VPNK assigns. On the router's link to the clients, or behind the NAT. With load, it stands for that
# many clients instead, each a connection of its own with an IPv6 address for intern's alone.
{ name, lan, address, outer, auth, service, psk, pki, ike, esp, load, ... }:
{ lib, pkgs, ... }:
let
  loads = map (i: "load${toString i}") (lib.range 1 load);
in
{
  virtualisation.interfaces.uplink.vlan = lan;
  networking.interfaces.uplink = {
    ipv6.addresses = [ { address = address.v6; prefixLength = 64; } ];
    ipv4.addresses = [ { address = address.v4; prefixLength = 24; } ];
  };
  networking.defaultGateway6 = { address = "2001:db8:${toString lan}::1"; interface = "uplink"; };
  networking.defaultGateway = { address = "10.0.${toString lan}.1"; interface = "uplink"; };
  environment.systemPackages = [ pkgs.strongswan pkgs.socat pkgs.iperf3 ];
  environment.etc = lib.optionalAttrs (auth == "pubkey") { "swanctl/private/${name}.pem".source = "${pki}/${name}.key"; };
  services.strongswan-swanctl = {
    enable = true;
    swanctl = if load > 0 then {
      connections = lib.genAttrs loads (id: {
        remote_addrs = [ service.${outer} ];
        vips = [ "::" ];
        local.main = { auth = "psk"; inherit id; };
        remote.main = { auth = "psk"; id = "vpn.test"; };
        children.${id} = { remote_ts = [ "2001:db8:3::1/128" ]; } // esp;
      } // ike);
      secrets.ike = lib.genAttrs loads psk;
    } else {
      connections.vpn = {
        remote_addrs = [ service.${outer} ];
        vips = [ "::" "0.0.0.0" ];
        dpd_delay = "2s";
        local.main = {
          psk = { auth = "psk"; };
          pubkey = { auth = "pubkey"; certs = [ "${pki}/${name}.pem" ]; };
          eap = { auth = "eap-mschapv2"; };
        }.${auth} // { id = name; };
        remote.main =
          (if auth == "psk" then { auth = "psk"; } else { auth = "pubkey"; cacerts = [ "${pki}/ca.pem" ]; })
          // { id = "vpn.test"; };
        # Connect again at once when the VPNK deletes the SA.
        children.vpn = { remote_ts = [ "::/0" "0.0.0.0/0" ]; close_action = "start"; } // esp;
        # Started by the test only: a second CHILD SA, and one with extended sequence numbers.
        children.extra = { remote_ts = [ "2001:db8:3::1/128" ]; } // esp;
        children.esn = { remote_ts = [ "10.0.3.1/32" ]; esp_proposals = [ "aes128gcm16-esn" ]; };
      } // ike;
      secrets = {
        psk.ike.vpn = psk name;
        pubkey = { };
        eap.eap.vpn = { id.main = name; secret = "move"; };
      }.${auth};
    };
  };
}
