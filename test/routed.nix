# A route-based client, as production's: a network of its own on a dummy link, behind an XFRM interface. Its SA's
# selectors cover everything both ways; the routes into the interface decide what it carries, here intern's networks.
# The first packet into the interface sets the SA up.
{ name, lan, address, vip, outer, service, psk, mbb, ike, esp, ... }:
{ lib, pkgs, ... }:
{
  virtualisation.interfaces.uplink.vlan = lan;
  networking.interfaces.uplink = {
    ipv6.addresses = [ { address = address.v6; prefixLength = 64; } ];
    ipv4.addresses = [ { address = address.v4; prefixLength = 24; } ];
  };
  networking.defaultGateway6 = { address = "2001:db8:${toString lan}::1"; interface = "uplink"; };
  networking.defaultGateway = { address = "10.0.${toString lan}.1"; interface = "uplink"; };
  environment.systemPackages = [ pkgs.strongswan pkgs.socat pkgs.iperf3 ];

  systemd.services.tunnel = {
    wantedBy = [ "multi-user.target" "strongswan-swanctl.service" ];
    before = [ "strongswan-swanctl.service" ];
    after = [ "network.target" ];
    path = [ pkgs.iproute2 ];
    serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
    script = ''
      ip link add lan type dummy
      ip addr add ${vip.v6}/64 dev lan nodad
      ip addr add ${vip.v4}/24 dev lan
      ip link set lan up
      # No link-local address: what the kernel sends from one, as MLD reports, would keep the SA from going idle.
      ip link add ipsec0 type xfrm dev uplink if_id 1
      ip link set ipsec0 addrgenmode none
      ip link set ipsec0 up
      ip -6 route add 2001:db8:3::/64 dev ipsec0 src ${vip.v6}
      ip -4 route add 10.0.3.0/24 dev ipsec0 src ${vip.v4}
    '';
  };

  services.strongswan-swanctl = {
    enable = true;
    # As production's client package on strongSwan before 6.0: the old IKE SA goes before the new one comes.
    strongswan.extraConfig = lib.optionalString (!mbb) ''
      charon {
        make_before_break = no
      }
    '';
    swanctl = {
      connections.vpn = {
        remote_addrs = [ service.${outer} ];
        dpd_delay = "2s";
        local.main = { auth = "psk"; id = name; };
        remote.main = { auth = "psk"; id = "vpn.test"; };
        children.vpn = {
          local_ts = [ "::/0" "0.0.0.0/0" ];
          remote_ts = [ "::/0" "0.0.0.0/0" ];
          if_id_in = "1";
          if_id_out = "1";
          start_action = "trap";
        } // esp;
      } // ike;
      secrets.ike.vpn = psk name;
    };
  };
}
