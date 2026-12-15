# The client's tunnel moves from vpnk1 to vpnk3 and back, keeping its address, while pings and a TCP connection run
# through it: the service address moves to the other VPNK, the old one deletes the SA, the client connects again.
# vpnk2 of the drawing has no link to the router and is left out.
{ lib, ... }:
let
  service = "2001:db8:4::1";
  vip = "2001:db8:100::10";
  psk = { id = { vpn = "vpn.test"; client = "client"; }; secret = "move"; };
  vpnk = n: active: import ./vpnk.nix { inherit n active psk service vip; };
  # BGP sessions to both VPNKs on the link whose prefix is net, their routes into the kernel.
  peers = { routerId, as, net }: ''
    router id ${routerId};

    protocol device {}

    protocol kernel {
      ipv6 { import none; export all; };
    }

    template bgp vpnk {
      local as ${as};
      ipv6 { import all; export none; };
    }

    protocol bgp vpnk1 from vpnk { neighbor ${net}::11 as 65001; }
    protocol bgp vpnk3 from vpnk { neighbor ${net}::13 as 65001; }
  '';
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

  nodes = {
    client = { pkgs, ... }: {
      virtualisation.interfaces.uplink.vlan = 1;
      networking.interfaces.uplink.ipv6.addresses = [ { address = "2001:db8:1::10"; prefixLength = 64; } ];
      networking.defaultGateway6 = { address = "2001:db8:1::1"; interface = "uplink"; };
      environment.systemPackages = [ pkgs.strongswan pkgs.socat ];
      services.strongswan-swanctl = {
        enable = true;
        swanctl = {
          connections.vpn = {
            remote_addrs = [ service ];
            vips = [ "::" ];
            local.psk = { auth = "psk"; id = "client"; };
            remote.psk = { auth = "psk"; id = "vpn.test"; };
            # Connect again at once when the VPNK deletes the SA.
            children.vpn = { remote_ts = [ "::/0" ]; close_action = "start"; };
          };
          secrets.ike.vpn = psk;
        };
      };
    };

    router = {
      virtualisation.interfaces = { clients.vlan = 1; vpnks.vlan = 2; };
      networking.interfaces.clients.ipv6.addresses = [ { address = "2001:db8:1::1"; prefixLength = 64; } ];
      networking.interfaces.vpnks.ipv6.addresses = [ { address = "2001:db8:2::1"; prefixLength = 64; } ];
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
      services.bird = {
        enable = true;
        config = peers { routerId = "10.0.0.200"; as = "65100"; net = "2001:db8:2"; };
      };
    };

    vpnk1 = vpnk 1 true;
    vpnk3 = vpnk 3 false;

    intern = { pkgs, ... }: {
      virtualisation.interfaces.vpnks.vlan = 3;
      networking.interfaces.vpnks.ipv6.addresses = [ { address = "2001:db8:3::1"; prefixLength = 64; } ];
      environment.systemPackages = [ pkgs.socat ];
      services.bird = {
        enable = true;
        config = peers { routerId = "10.0.0.100"; as = "65000"; net = "2001:db8:3"; };
      };
    };
  };

  testScript = ''
    import re
    import time

    service = "${service}"
    vip = "${vip}"
    outside = {vpnk1: "2001:db8:2::11", vpnk3: "2001:db8:2::13"}
    inside = {vpnk1: "2001:db8:3::11", vpnk3: "2001:db8:3::13"}
    sas = "swanctl --list-sas --raw"
    tcp = "ss -Htn state established '( sport = :5000 )' | awk '{print $4}'"

    def held(vpnk):
        return f"ip -6 route show {service} | grep -qF 'via {outside[vpnk]} '"

    def routed(vpnk):
        return f"ip -6 route show {vip} | grep -qF 'via {inside[vpnk]} '"

    def connected(vpnk):
        vpnk.wait_until_succeeds(f"{sas} | grep -qF 'remote-vips=[{vip}]'")
        client.wait_until_succeeds(
            f"test $({sas} | grep -c state=ESTABLISHED) = 1 && {sas} | grep -qF 'local-vips=[{vip}]'"
        )

    start_all()

    with subtest("bgp"):
        for machine in (router, intern):
            for name in ("vpnk1", "vpnk3"):
                machine.wait_until_succeeds(f"birdc show protocols {name} | grep -q Established")

    with subtest("connect"):
        for machine in (client, vpnk1):
            machine.wait_for_unit("strongswan-swanctl.service")
        router.wait_until_succeeds(held(vpnk1))
        client.wait_until_succeeds(f"ping -c 1 -W 1 {service}")
        client.succeed("swanctl --initiate --child vpn")
        connected(vpnk1)
        intern.wait_until_succeeds(routed(vpnk1))
        client.succeed("ping -c 1 -W 2 2001:db8:3::1")

    with subtest("tcp"):
        intern.execute("socat -u TCP6-LISTEN:5000 CREATE:/tmp/rx >/dev/null 2>&1 &")
        intern.wait_until_succeeds("ss -Hltn '( sport = :5000 )' | grep -q .")
        client.execute(
            "socat -u SYSTEM:'while true; do date +%s.%N; sleep 0.05; done' TCP6:[2001:db8:3::1]:5000 >/dev/null 2>&1 &"
        )
        intern.wait_until_succeeds(f"{tcp} | grep -qF '[{vip}]'")
        connection = intern.succeed(tcp)

    for old, new in ((vpnk1, vpnk3), (vpnk3, vpnk1)):
        with subtest(f"{old.name}-{new.name}"):
            new.wait_for_unit("strongswan-swanctl.service")
            client.execute("ping -n -i 0.01 2001:db8:3::1 >/tmp/ping 2>&1 &")
            time.sleep(1)
            new.succeed("birdc enable service")
            old.succeed("birdc disable service")
            # The client must reach the new VPNK when it connects again.
            router.succeed(f'timeout 10 sh -c "until {held(new)}; do sleep 0.01; done"')
            old.succeed("swanctl --terminate --ike client --force")
            connected(new)
            old.wait_until_fails(f"{sas} | grep -q state=")
            intern.wait_until_succeeds(routed(new))
            time.sleep(1)
            client.succeed("pkill -INT -x ping")
            client.wait_until_succeeds("grep -q 'packets transmitted' /tmp/ping")
            summary = re.search(r"(\d+) packets transmitted, (\d+) received", client.succeed("cat /tmp/ping"))
            assert summary, "ping printed no summary"
            sent, answered = map(int, summary.groups())
            print(f"{old.name} -> {new.name}: {sent - answered} of {sent} pings lost, one every 10 ms")
            assert sent - answered <= 50, f"{sent - answered} pings lost, more than 500 ms"

            before = int(intern.succeed("stat -c %s /tmp/rx"))
            intern.wait_until_succeeds(f"test $(stat -c %s /tmp/rx) -gt {before}")
            assert intern.succeed(tcp) == connection, "the TCP connection did not survive"
  '';
}
