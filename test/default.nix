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
  client = name: { address, nat ? false, ... }: { pkgs, ... }: {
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
  };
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

  nodes = lib.mapAttrs client clients // {
    nat = {
      virtualisation.interfaces = { inside.vlan = 5; outside.vlan = 1; };
      networking.interfaces.inside.ipv6.addresses = [ { address = "2001:db8:5::1"; prefixLength = 64; } ];
      networking.interfaces.outside.ipv6.addresses = [ { address = natAddress; prefixLength = 64; } ];
      networking.defaultGateway6 = { address = "2001:db8:1::1"; interface = "outside"; };
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
      networking.nftables = {
        enable = true;
        tables.nat = {
          family = "ip6";
          content = ''
            chain postrouting {
              type nat hook postrouting priority srcnat;
              oifname "outside" masquerade
            }
          '';
        };
      };
    };

    router = { pkgs, ... }:
      let
        steer = pkgs.runCommand "steer.o" { nativeBuildInputs = [ pkgs.llvmPackages.clang-unwrapped ]; } ''
          clang -O2 -g -Wall -target bpf -I${pkgs.linuxHeaders}/include -I${pkgs.libbpf}/include -c ${./steer.c} -o $out
        '';
      in
      {
        virtualisation.interfaces = { clients.vlan = 1; vpnks.vlan = 2; };
        networking.interfaces.clients.ipv6.addresses = [ { address = "2001:db8:1::1"; prefixLength = 64; } ];
        networking.interfaces.vpnks.ipv6 = {
          addresses = [ { address = "2001:db8:2::1"; prefixLength = 64; } ];
          # The service address is at vpnk1, and at vpnk<n> for the packets steer marks 10<n>.
          routes = [ { address = service; prefixLength = 128; via = "2001:db8:2::11"; } ] ++ map (n: {
            address = service;
            prefixLength = 128;
            via = "2001:db8:2::1${n}";
            options.table = "10${n}";
          }) [ "1" "2" "3" ];
        };
        boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;

        # Clients reach the VPNKs at the service address only: MOBIKE would otherwise fall back to the addresses the
        # VPNKs advertise, past steer.
        networking.nftables = {
          enable = true;
          tables.vpnks = {
            family = "ip6";
            content = ''
              chain forward {
                type filter hook forward priority filter;
                iifname "clients" ip6 daddr 2001:db8:2::/64 drop
              }
            '';
          };
        };

        environment.systemPackages = [ pkgs.bpftools ];
        systemd.services.steer = {
          wantedBy = [ "multi-user.target" ];
          bindsTo = [ "sys-subsystem-net-devices-clients.device" ];
          after = [ "sys-subsystem-net-devices-clients.device" ];
          path = [ pkgs.bpftools pkgs.iproute2 ];
          serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
          script = ''
            bpftool prog load ${steer} /sys/fs/bpf/steer pinmaps /sys/fs/bpf/steer-maps
            bpftool net attach tcx_ingress pinned /sys/fs/bpf/steer dev clients
            for n in 1 2 3; do ip -6 rule add fwmark 10$n lookup 10$n; done
          '';
        };

        # A connection per VPNK, whose spis sends a line for each SPI that comes or goes.
        systemd.sockets.sas = {
          wantedBy = [ "sockets.target" ];
          listenStreams = [ "4711" ];
          socketConfig.Accept = true;
        };
        systemd.services."sas@" = {
          requires = [ "steer.service" ];
          after = [ "steer.service" ];
          path = [ pkgs.bpftools ];
          serviceConfig = { StandardInput = "socket"; StandardOutput = "journal"; StandardError = "journal"; };
          script = ''
            bytes() { echo "$1" | sed "s/../& /g"; }
            while read -r op key value; do
              if [ "$op" = update ]; then
                bpftool map update pinned /sys/fs/bpf/steer-maps/sas key hex $(bytes "$key") value hex $(bytes "$value")
              else
                bpftool map delete pinned /sys/fs/bpf/steer-maps/sas key hex $(bytes "$key")
              fi
            done
          '';
        };
      };

    vpnk1 = vpnk 1;
    vpnk2 = vpnk 2;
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
          protocol bgp vpnk2 from vpnk { neighbor 2001:db8:3::12 as 65001; }
          protocol bgp vpnk3 from vpnk { neighbor 2001:db8:3::13 as 65001; }
        '';
      };
    };
  };

  testScript = ''
    import ipaddress
    import re
    import struct
    import time

    service = "${service}"
    nat_address = "${natAddress}"
    address = {client1: "${clients.client1.address}"}
    vip = {
        client1: "${clients.client1.vip}",
        client2: "${clients.client2.vip}",
        client3: "${clients.client3.vip}",
    }
    inside = {vpnk1: "2001:db8:3::11", vpnk2: "2001:db8:3::12", vpnk3: "2001:db8:3::13"}
    clients_map = "/sys/fs/bpf/steer-maps/clients"
    sas_map = "/sys/fs/bpf/steer-maps/sas"
    buckets_map = "/sys/fs/bpf/steer-maps/buckets"

    def key(addr):
        return " ".join(f"{byte:02x}" for byte in ipaddress.IPv6Address(addr).packed)

    def key_of_spi(spi):
        return " ".join(spi[i:i + 2] for i in range(0, len(spi), 2)) + " 00" * (8 - len(spi) // 2)

    steer = {
        vpnk2: f"bpftool map update pinned {clients_map} key hex {key(address[client1])} value hex 66 00 00 00",
        vpnk3: f"bpftool map update pinned {clients_map} key hex {key(address[client1])} value hex 67 00 00 00",
        vpnk1: f"bpftool map delete pinned {clients_map} key hex {key(address[client1])}",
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
        for name in ("vpnk1", "vpnk2", "vpnk3"):
            intern.wait_until_succeeds(f"birdc show protocols {name} | grep -q Established")

    with subtest("connect"):
        for machine in (vpnk1, client1, client2, client3):
            machine.wait_for_unit("strongswan-swanctl.service")
        router.wait_for_unit("steer.service")
        for client in (client1, client2, client3):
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

    for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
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
        # client1 is at vpnk3 by its address in steer's map, then changes to one the map does not hold.
        move(vpnk1, vpnk3)
        # -I: after the change, charon's route in table 220 no longer names the client's address as its source.
        client1.execute(f"ping -n -i 0.01 -c 300 -W 1 -I {vip[client1]} 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        client1.succeed("ip -6 addr add 2001:db8:1::11/64 dev uplink nodad")
        client1.succeed("ip -6 addr del 2001:db8:1::10/64 dev uplink")
        # steer knows the SA by the SPIs vpnk3 reported: the MOBIKE update to the service address reaches vpnk3.
        client1.wait_until_succeeds(
            f"{sas} | grep -qF 'local-host=2001:db8:1::11 ' && {sas} | grep -qF 'remote-host={service} '"
        )
        vpnk3.succeed(holds(client1))
        vpnk1.fail(holds(client1))
        assert lost(client1) <= 50, "client1 lost more than 500 ms"
        carries_on()

    with subtest("rekey"):
        # New SPIs travel encrypted: the router learns them from spis only.
        client1.execute(f"ping -n -i 0.01 -c 500 -W 1 -I {vip[client1]} 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        for sa, field in (("--ike vpn", "initiator-spi"), ("--child vpn", "spi-in")):
            before = client1.succeed(f"{sas} | grep -o '{field}=[0-9a-f]*'").strip()
            client1.succeed(f"swanctl --rekey {sa}")
            client1.wait_until_succeeds(f"{sas} | grep -o '{field}=[0-9a-f]*' | grep -qvxF '{before}'")
        vpnk3.succeed(holds(client1))
        assert lost(client1) <= 50, "client1 lost more than 500 ms"
        carries_on()

    with subtest("nat"):
        # client2 and client3 come from the NAT's address. Its entry in clients moves client3's next SA to vpnk3 and
        # goes once vpnk3 has reported that SA; client2's SA stays at vpnk1 by its SPIs.
        untouched = client2.succeed(spi)
        for client in (client2, client3):
            client.execute("ping -n -i 0.01 -c 500 -W 1 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        router.succeed(f"bpftool map update pinned {clients_map} key hex {key(nat_address)} value hex 67 00 00 00")
        vpnk1.succeed("swanctl --terminate --ike client3 --force")
        connected(vpnk3, client3)
        client3.succeed(f"{sas} | grep -qF encap=yes")
        outbound = client3.succeed(f"{sas} | grep -o 'spi-out=[0-9a-f]*'").strip().removeprefix("spi-out=")
        router.wait_until_succeeds(f"bpftool map lookup pinned {sas_map} key hex {key_of_spi(outbound)}")
        router.succeed(f"bpftool map delete pinned {clients_map} key hex {key(nat_address)}")
        assert lost(client3) <= 50, "client3 lost more than 500 ms"
        assert lost(client2) == 0, "client2 lost pings"
        assert client2.succeed(spi) == untouched, "client2's SA changed"
        vpnk1.succeed(holds(client2))

    with subtest("nat-address"):
        # The NAT changes its address, which its clients do not notice: steer goes by the SPIs, and each VPNK follows
        # the ESP that arrives from the new address.
        for client in (client2, client3):
            client.execute("ping -n -i 0.01 -c 500 -W 1 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        nat.succeed("ip -6 addr add 2001:db8:1::51/64 dev outside nodad")
        # Removing the old address drops its masquerade entries: what follows leaves from the new one.
        nat.succeed("ip -6 addr del 2001:db8:1::50/64 dev outside")
        for vpnk, client in ((vpnk1, client2), (vpnk3, client3)):
            vpnk.wait_until_succeeds(
                f"{sas} | grep -F 'remote-vips=[{vip[client]}]' | grep -qF 'remote-host=2001:db8:1::51 '"
            )
            assert lost(client) <= 50, f"{client.name} lost more than 500 ms"

    vpnks = (vpnk1, vpnk2, vpnk3)

    # steer.c's bucket(), to tell where a new connection goes.
    def bucket(addr):
        words = struct.unpack("<4I", ipaddress.IPv6Address(addr).packed)
        h = words[0] ^ words[1] ^ words[2] ^ words[3]
        h ^= h >> 16
        h = (h * 0x45D9F3B) & 0xFFFFFFFF
        h ^= h >> 16
        return h % 16

    def fill(marks):
        for i, mark in enumerate(marks):
            router.succeed(f"bpftool map update pinned {buckets_map} key {i} 0 0 0 value {mark} 0 0 0")

    with subtest("spread"):
        # New connections go by a hash of the sender's address: client1's own, the NAT's for client2 and client3.
        marks = [101 + i % 3 for i in range(16)]
        fill(marks)
        for client, source in ((client1, "2001:db8:1::11"), (client2, "2001:db8:1::51"), (client3, "2001:db8:1::51")):
            holder = next(vpnk for vpnk in vpnks if vpnk.execute(holds(client))[0] == 0)
            holder.succeed(f"swanctl --terminate --ike {client.name} --force")
            connected(vpnks[marks[bucket(source)] - 101], client)
        carries_on()

    with subtest("drain"):
        # vpnk1's buckets go to vpnk2, then vpnk1 lets go of its clients one by one, and each connects again at vpnk2.
        fill([102 if mark == 101 else mark for mark in marks])
        drained = [client for client in (client1, client2, client3) if vpnk1.execute(holds(client))[0] == 0]
        assert drained, "vpnk1 holds no client"
        untouched = {client: client.succeed(spi) for client in (client1, client2, client3) if client not in drained}
        for client in (client1, client2, client3):
            client.execute(f"ping -n -i 0.01 -c 1000 -W 1 -I {vip[client]} 2001:db8:3::1 >/tmp/ping 2>&1 &")
        time.sleep(1)
        for client in drained:
            vpnk1.succeed(f"swanctl --terminate --ike {client.name} --force")
            connected(vpnk2, client)
        vpnk1.fail(f"{sas} | grep -q state=")
        for client in drained:
            assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        for client, before in untouched.items():
            assert lost(client) == 0, f"{client.name} lost pings"
            assert client.succeed(spi) == before, f"{client.name}'s SA changed"
  '';
}
