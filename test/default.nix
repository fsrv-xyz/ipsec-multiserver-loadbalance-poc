# client1's tunnel moves from vpnk1 to vpnk2, vpnk3 and back to vpnk1, keeping its address, while pings and a TCP
# connection run through it: the router sends its packets to the next VPNK, the old one deletes the SA, client1
# connects again. client2 stays on vpnk1 untouched, behind a NAT it shares with client3, which moves too. Unlike in
# the drawing, vpnk2 has a link to the router, as the others.
{ lib, ... }:
let
  service = "2001:db8:4::1";
  natAddress = "2001:db8:1::50";
  clients = {
    client1 = { address = "2001:db8:1::10"; vip = "2001:db8:100::10"; };
    client2 = { address = "2001:db8:5::20"; vip = "2001:db8:100::20"; nat = true; };
    client3 = { address = "2001:db8:5::30"; vip = "2001:db8:100::30"; nat = true; };
  };
  psk = name: { id = { vpn = "vpn.test"; client = name; }; secret = "move"; };
  vpnk = n: import ./vpnk.nix { inherit n psk service clients; };
in
{
  name = "move";

  defaults = {
    virtualisation.memorySize = 384;
    # Without the default user-mode NIC no route leads out of the test's network.
    virtualisation.qemu.networkingOptions = lib.mkForce [ ];
    networking.useDHCP = false;
    networking.firewall.enable = false;
  };

  nodes = lib.mapAttrs (name: client: import ./client.nix (client // { inherit name service psk; })) clients // {
    nat = import ./nat.nix { address = natAddress; };
    router = import ./router.nix { inherit service; };
    vpnk1 = vpnk 1;
    vpnk2 = vpnk 2;
    vpnk3 = vpnk 3;
    intern = ./intern.nix;
  };

  testScript = ''
    service = "${service}"
    nat_address = "${natAddress}"
    address = {client1: "${clients.client1.address}"}
    vip = {${lib.concatMapAttrsStringSep ", " (name: client: ''${name}: "${client.vip}"'') clients}}
  '' + builtins.readFile ./test.py;
}
