# client1's tunnel moves from vpnk1 to vpnk3 and back, keeping its address, while pings and a TCP connection run through
# it: the router sends its packets to the other VPNK, the old one deletes the SA, client1 connects again. client2 stays
# on vpnk1 untouched. vpnk2 of the drawing has no link to the router and is left out.
{ lib, ... }:
let
  service = "2001:db8:4::1";
  clients = {
    client1 = { address = "2001:db8:1::10"; vip = "2001:db8:100::10"; };
    client2 = { address = "2001:db8:1::20"; vip = "2001:db8:100::20"; };
  };
  psk = name: { id = { vpn = "vpn.test"; client = name; }; secret = "move"; };
  vpnk = n: import ./vpnk.nix { inherit n psk service clients; };
  client = name: { address, ... }: { pkgs, ... }: {
    virtualisation.interfaces.uplink.vlan = 1;
    networking.interfaces.uplink.ipv6.addresses = [ { inherit address; prefixLength = 64; } ];
    networking.defaultGateway6 = { address = "2001:db8:1::1"; interface = "uplink"; };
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
  };
in
{
  name = "move";

  defaults = {
    virtualisation.memorySize = 512;
    # Without the default user-mode NIC no route leads out of the test's network.
    virtualisation.qemu.networkingOptions = lib.mkForce [ ];
    networking.useDHCP = false;
    networking.firewall.enable = false;
  };

  nodes = lib.mapAttrs client clients // {
    router = {
      virtualisation.interfaces = { clients.vlan = 1; vpnks.vlan = 2; };
      networking.interfaces.clients.ipv6.addresses = [ { address = "2001:db8:1::1"; prefixLength = 64; } ];
      networking.interfaces.vpnks.ipv6 = {
        addresses = [ { address = "2001:db8:2::1"; prefixLength = 64; } ];
        # The service address is at vpnk1, and at vpnk3 for the clients a rule sends to table 103.
        routes = [
          { address = service; prefixLength = 128; via = "2001:db8:2::11"; }
          { address = service; prefixLength = 128; via = "2001:db8:2::13"; options.table = "103"; }
        ];
      };
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
    };

    vpnk1 = vpnk 1;
    vpnk3 = vpnk 3;

    intern = { pkgs, ... }: {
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
          protocol bgp vpnk3 from vpnk { neighbor 2001:db8:3::13 as 65001; }
        '';
      };
    };
  };

  testScript = ''
    import re
    import time

    service = "${service}"
    address = {client1: "${clients.client1.address}", client2: "${clients.client2.address}"}
    vip = {client1: "${clients.client1.vip}", client2: "${clients.client2.vip}"}
    inside = {vpnk1: "2001:db8:3::11", vpnk3: "2001:db8:3::13"}
    steer = {
        vpnk3: f"ip -6 rule add from {address[client1]} to {service} lookup 103",
        vpnk1: f"ip -6 rule del from {address[client1]} to {service}",
    }
    sas = "swanctl --list-sas --raw"
    spi = f"{sas} | grep -o 'spi-in=[0-9a-f]*'"
    tcp = "ss -Htn state established '( sport = :5000 )' | awk '{print $4}'"

    def holds(client):
        return f"{sas} | grep -qF 'remote-vips=[{vip[client]}]'"

    def routed(vpnk, client):
        return f"ip -6 route show {vip[client]} | grep -qF 'via {inside[vpnk]} '"

    def connected(vpnk, client):
        vpnk.wait_until_succeeds(holds(client))
        client.wait_until_succeeds(
            f"test $({sas} | grep -c state=ESTABLISHED) = 1 && {sas} | grep -qF 'local-vips=[{vip[client]}]'"
        )
        intern.wait_until_succeeds(routed(vpnk, client))

    def lost(client):
        client.wait_until_succeeds("grep -q 'packets transmitted' /tmp/ping")
        summary = re.search(r"(\d+) packets transmitted, (\d+) received", client.succeed("cat /tmp/ping"))
        assert summary, "ping printed no summary"
        sent, answered = map(int, summary.groups())
        print(f"{client.name}: {sent - answered} of {sent} pings lost, one every 10 ms")
        return sent - answered

    def move(old, new):
        router.succeed(steer[new])
        old.succeed("swanctl --terminate --ike client1 --force")
        connected(new, client1)
        old.fail(holds(client1))

    def carries_on():
        before = int(intern.succeed("stat -c %s /tmp/rx"))
        intern.wait_until_succeeds(f"test $(stat -c %s /tmp/rx) -gt {before}")
        assert intern.succeed(tcp) == connection, "client1's TCP connection did not survive"

    start_all()

    with subtest("bgp"):
        for name in ("vpnk1", "vpnk3"):
            intern.wait_until_succeeds(f"birdc show protocols {name} | grep -q Established")

    with subtest("connect"):
        for machine in (vpnk1, client1, client2):
            machine.wait_for_unit("strongswan-swanctl.service")
        for client in (client1, client2):
            client.wait_until_succeeds(f"ping -c 1 -W 1 {service}")
            client.succeed("swanctl --initiate --child vpn")
            connected(vpnk1, client)
            client.succeed("ping -c 1 -W 2 2001:db8:3::1")

    with subtest("tcp"):
        intern.execute("socat -u TCP6-LISTEN:5000 CREATE:/tmp/rx >/dev/null 2>&1 &")
        intern.wait_until_succeeds("ss -Hltn '( sport = :5000 )' | grep -q .")
        client1.execute(
            "socat -u SYSTEM:'while true; do date +%s.%N; sleep 0.05; done' TCP6:[2001:db8:3::1]:5000 >/dev/null 2>&1 &"
        )
        intern.wait_until_succeeds(f"{tcp} | grep -qF '[{vip[client1]}]'")
        connection = intern.succeed(tcp)

    for old, new in ((vpnk1, vpnk3), (vpnk3, vpnk1)):
        with subtest(f"{old.name}-{new.name}"):
            new.wait_for_unit("strongswan-swanctl.service")
            untouched = client2.succeed(spi)
            for client in (client1, client2):
                # A count rather than a kill, so that ping waits for the replies still under way.
                client.execute("ping -n -i 0.01 -c 500 -W 1 2001:db8:3::1 >/tmp/ping 2>&1 &")
            time.sleep(1)
            move(old, new)
            assert lost(client1) <= 50, "client1 lost more than 500 ms"
            assert lost(client2) == 0, "client2 lost pings"
            assert client2.succeed(spi) == untouched, "client2's SA changed"
            vpnk1.succeed(holds(client2))
            intern.succeed(routed(vpnk1, client2))
            carries_on()

    with subtest("roam"):
        # client1 is at vpnk3 by the router's rule, then changes to an address the rule does not match.
        move(vpnk1, vpnk3)
        # -I: after the change, charon's route in table 220 no longer names the client's address as its source.
        client1.execute(f"ping -n -i 0.01 -c 300 -W 1 -I {vip[client1]} 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        client1.succeed("ip -6 addr add 2001:db8:1::11/64 dev uplink nodad")
        client1.succeed("ip -6 addr del 2001:db8:1::10/64 dev uplink")
        # MOBIKE reaches vpnk3 at the outside address vpnk3 advertised, past the rule and the service address.
        client1.wait_until_succeeds(
            f"{sas} | grep -qF 'local-host=2001:db8:1::11 ' && {sas} | grep -qF 'remote-host=2001:db8:2::13 '"
        )
        vpnk3.succeed(holds(client1))
        vpnk1.fail(holds(client1))
        assert lost(client1) <= 50, "client1 lost more than 500 ms"
        carries_on()
  '';
}
