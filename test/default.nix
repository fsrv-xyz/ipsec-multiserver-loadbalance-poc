# The nodes all tests share: clients, on the router's link or behind the NAT, the router, three VPNKs and intern. Every
# link, and every tunnel, carries IPv4 and IPv6. Unlike in the drawing, vpnk2 has a link to the router, as the others.
# prod: production's settings, ESP in UDP always, no AEAD, a key exchange in every CHILD SA rekey.
{ name, script, clients, prod ? false }:
{ lib, hostPkgs, ... }:
let
  service = { v6 = "2001:db8:4::1"; v4 = "10.0.4.1"; };
  natAddress = { v6 = "2001:db8:1::50"; v4 = "10.0.1.50"; };
  # Behind the NAT on lan 5, else on the router's link to the clients, lan 1; outer is the family of the tunnel itself.
  # auth: psk, a key both hold; pubkey, certificates both ways; eap, the client by EAP-MSCHAPv2, the VPNK by its
  # certificate. route: route-based, as production's clients, with a network of its own, whose first addresses stand
  # in for vip; mbb: whether it authenticates anew make-before-break. load: that many connections instead, load1 to
  # load<n>, each with an address of its own.
  client = { host, nat ? false, outer ? "v6", auth ? "psk", libreswan ? false, route ? false, mbb ? true, load ? 0 }:
    rec {
      inherit outer auth libreswan route mbb load;
      lan = if nat then 5 else 1;
      address = { v6 = "2001:db8:${toString lan}::${toString host}"; v4 = "10.0.${toString lan}.${toString host}"; };
      vip = if route then { v6 = "2001:db8:200:${toString host}::1"; v4 = "10.200.${toString host}.1"; }
        else { v6 = "2001:db8:100::${toString host}"; v4 = "10.100.0.${toString host}"; };
      # What the VPNK holding the client announces to intern.
      net = if route then { v6 = "2001:db8:200:${toString host}::/64"; v4 = "10.200.${toString host}.0/24"; } else vip;
    };
  all = lib.mapAttrs (_: client) clients;
  psk = name: { id = { vpn = "vpn.test"; client = name; }; secret = "move"; };
  ike = lib.optionalAttrs prod { encap = true; proposals = [ "aes256-sha256-prfsha256-ecp256-ecp384" ]; };
  esp = lib.optionalAttrs prod { esp_proposals = [ "aes256-sha256-ecp256-ecp384" ]; };
  pki = hostPkgs.runCommand "pki" { nativeBuildInputs = [ hostPkgs.strongswan ]; } ''
    mkdir $out
    export STRONGSWAN_CONF=$(mktemp)
    pki --gen --type ed25519 --outform pem > $out/ca.key
    pki --self --ca --in $out/ca.key --dn CN=ca --outform pem > $out/ca.pem
    for id in vpn.test ${lib.concatStringsSep " " (lib.attrNames all)}; do
      pki --gen --type ed25519 --outform pem > $out/$id.key
      pki --pub --in $out/$id.key | pki --issue --cacert $out/ca.pem --cakey $out/ca.key --dn CN=$id --san $id \
        --outform pem > $out/$id.pem
    done
  '';
  vpnk = n: import ./vpnk.nix { inherit n psk pki service prod ike esp; clients = all; };
  python = attr: "{${lib.concatMapAttrsStringSep ", " (name: client: ''${name}: "${attr client}"'') all}}";
  tuple = pred: "(${lib.concatMapStrings (name: "${name}, ") (lib.attrNames (lib.filterAttrs (_: pred) all))})";
in
{
  inherit name;

  defaults = {
    virtualisation.memorySize = 384;
    # Without the default user-mode NIC no route leads out of the test's network.
    virtualisation.qemu.networkingOptions = lib.mkForce [ ];
    networking.useDHCP = false;
    networking.firewall.enable = false;
  };

  nodes = lib.mapAttrs (name: client:
    import (if client.libreswan then ./libreswan.nix else if client.route then ./routed.nix else ./client.nix)
      (client // { inherit name service psk pki prod ike esp; })
  ) all // {
    nat = import ./nat.nix { address = natAddress; };
    router = import ./router.nix { inherit service; };
    vpnk1 = vpnk 1;
    vpnk2 = vpnk 2;
    vpnk3 = vpnk 3;
    intern = ./intern.nix;
  };

  testScript = ''
    prod = ${if prod then "True" else "False"}
    clients = ${tuple (client: !client.libreswan && client.load == 0)}
    routed_clients = ${tuple (client: client.route)}
    service = {"v6": "${service.v6}", "v4": "${service.v4}"}
    nat_address = {"v6": "${natAddress.v6}", "v4": "${natAddress.v4}"}
    address = ${python (client: client.address.${client.outer})}
    outer = ${python (client: client.outer)}
    vip = ${python (client: client.vip.v6)}
    vip4 = ${python (client: client.vip.v4)}
    net = ${python (client: client.net.v6)}
    net4 = ${python (client: client.net.v4)}
  '' + lib.concatMapStrings builtins.readFile [ ./lib.py ./setup.py script ];
}
