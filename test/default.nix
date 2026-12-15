# client1 (IPv6) and client4 (IPv4) move from vpnk1 to vpnk2, vpnk3 and back to vpnk1, keeping their addresses, while
# pings and a TCP connection run through the tunnel: the router sends their packets to the next VPNK, the old one
# deletes the SA, the client connects again. client2 stays on vpnk1 untouched, behind an IPv4 NAT it shares with
# client3, which moves too. Every link, and every tunnel, carries IPv4 and IPv6. Unlike in the drawing, vpnk2 has a
# link to the router, as the others.
{ lib, ... }:
let
  service = { v6 = "2001:db8:4::1"; v4 = "10.0.4.1"; };
  natAddress = { v6 = "2001:db8:1::50"; v4 = "10.0.1.50"; };
  # Behind the NAT on lan 5, else on the router's link to the clients, lan 1; outer is the family of the tunnel itself.
  client = { host, nat ? false, outer ? "v6" }: rec {
    inherit outer;
    lan = if nat then 5 else 1;
    address = { v6 = "2001:db8:${toString lan}::${toString host}"; v4 = "10.0.${toString lan}.${toString host}"; };
    vip = { v6 = "2001:db8:100::${toString host}"; v4 = "10.100.0.${toString host}"; };
  };
  clients = lib.mapAttrs (_: client) {
    client1 = { host = 10; };
    client2 = { host = 20; nat = true; outer = "v4"; };
    client3 = { host = 30; nat = true; outer = "v4"; };
    client4 = { host = 40; outer = "v4"; };
  };
  psk = name: { id = { vpn = "vpn.test"; client = name; }; secret = "move"; };
  vpnk = n: import ./vpnk.nix { inherit n psk service clients; };
  python = attr: "{${lib.concatMapAttrsStringSep ", " (name: client: ''${name}: "${attr client}"'') clients}}";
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
    service = {"v6": "${service.v6}", "v4": "${service.v4}"}
    nat_address = "${natAddress.v4}"
    address = ${python (client: client.address.${client.outer})}
    outer = ${python (client: client.outer)}
    vip = ${python (client: client.vip.v6)}
    vip4 = ${python (client: client.vip.v4)}
  '' + builtins.readFile ./test.py;
}
