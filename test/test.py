import ipaddress
import re
import struct
import time

inside = {vpnk1: "2001:db8:3::11", vpnk2: "2001:db8:3::12", vpnk3: "2001:db8:3::13"}
clients_map = "/sys/fs/bpf/steer_clients"
sas_map = "/sys/fs/bpf/steer_sas"
buckets_map = "/sys/fs/bpf/steer_buckets"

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
    # The VPNK's own range of inbound ESP SPIs, 0xn0000000 to 0xnfffffff.
    vpnk.succeed(f"{sas} | grep -F 'remote-vips=[{vip[client]}]' | grep -q 'spi-in={vpnk.name[-1]}'")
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

def drain(old, into):
    # old takes no new connection, then lets go of its clients one by one, each connecting again at into.
    marks[:] = [100 + int(into.name[-1]) if mark == 100 + int(old.name[-1]) else mark for mark in marks]
    fill(marks)
    moved = [client for client in (client1, client2, client3) if old.execute(holds(client))[0] == 0]
    for client in moved:
        old.succeed(f"swanctl --terminate --ike {client.name} --force")
        connected(into, client)
    old.fail(f"{sas} | grep -q state=")
    return moved

def elsewhere(vpnk):
    return {client: client.succeed(spi) for client in (client1, client2, client3) if vpnk.execute(holds(client))[0]}

def ping_all():
    for client in (client1, client2, client3):
        client.execute(f"ping -n -i 0.01 -c 1000 -W 1 -I {vip[client]} 2001:db8:3::1 >/tmp/ping 2>&1 &")
    time.sleep(1)

with subtest("drain"):
    untouched = elsewhere(vpnk1)
    ping_all()
    moved = drain(vpnk1, vpnk2)
    assert moved, "vpnk1 held no client"
    for client in moved:
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
    for client, before in untouched.items():
        assert lost(client) == 0, f"{client.name} lost pings"
        assert client.succeed(spi) == before, f"{client.name}'s SA changed"

with subtest("rotate"):
    # Each VPNK in turn is drained into the one serviced before it, then switched off and on: every client moves
    # once.
    serviced = vpnk1
    for vpnk in vpnks:
        if vpnk is not vpnk1:
            untouched = elsewhere(vpnk)
            drain(vpnk, serviced)
            for client, before in untouched.items():
                assert client.succeed(spi) == before, f"{client.name} moved twice"
        vpnk.shutdown()
        vpnk.start()
        vpnk.wait_for_unit("spis.service")
        intern.wait_until_succeeds(f"birdc show protocols {vpnk.name} | grep -q Established")
        serviced = vpnk
    carries_on()

with subtest("steer-restart"):
    # steer is loaded again into the maps it left: each client keeps its VPNK.
    untouched = {client: client.succeed(spi) for client in (client1, client2, client3)}
    ping_all()
    router.succeed("systemctl restart steer.service")
    for client, before in untouched.items():
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        assert client.succeed(spi) == before, f"{client.name}'s SA changed"

with subtest("router-crash"):
    # The router comes back with empty maps. Each spis learns so from a TCP keepalive, starts over and reports its
    # SAs again: every client reaches intern through its old SA, client1 at vpnk2, past the default to vpnk1.
    untouched = {client: client.succeed(spi) for client in (client1, client2, client3)}
    vpnk2.succeed(holds(client1))
    router.crash()
    router.start()
    router.wait_for_unit("steer.service")
    for client, before in untouched.items():
        client.wait_until_succeeds(f"ping -c 1 -W 1 -I {vip[client]} 2001:db8:3::1", timeout=120)
        assert client.succeed(spi) == before, f"{client.name}'s SA changed"
