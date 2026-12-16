import ipaddress
import json
import re
import struct
import time

clients = (client1, client2, client3, client4)
vpnks = (vpnk1, vpnk2, vpnk3)
clients_map = "/sys/fs/bpf/steer_clients"
sas_map = "/sys/fs/bpf/steer_sas"
buckets_map = "/sys/fs/bpf/steer_buckets"
sas = "swanctl --list-sas --raw"
spi = f"{sas} | grep -o -e 'initiator-spi=[0-9a-f]*' -e 'spi-in=[0-9a-f]*'"
tcp = "ss -Htn state established '( sport = :5000 )' | awk '{print $4}'"

# steer's maps hold IPv4 addresses as IPv4-mapped IPv6 ones.
def mapped(addr):
    ip = ipaddress.ip_address(addr)
    return ipaddress.IPv6Address(f"::ffff:{ip}") if ip.version == 4 else ip

def key(addr):
    return " ".join(f"{byte:02x}" for byte in mapped(addr).packed)

def key_of_spi(spi):
    return " ".join(spi[i:i + 2] for i in range(0, len(spi), 2)) + " 00" * (8 - len(spi) // 2)

# steer.c's bucket(), to tell where a new connection goes.
def bucket(addr):
    words = struct.unpack("<4I", mapped(addr).packed)
    h = words[0] ^ words[1] ^ words[2] ^ words[3]
    h ^= h >> 16
    h = (h * 0x45D9F3B) & 0xFFFFFFFF
    h ^= h >> 16
    return h % 16

def steer(client, vpnk):
    if vpnk is vpnk1:
        return f"bpftool map delete pinned {clients_map} key hex {key(address[client])}"
    mark = 100 + int(vpnk.name[-1])
    return f"bpftool map update pinned {clients_map} key hex {key(address[client])} value {mark} 0 0 0"

def holds(client):
    return f"{sas} | grep -qF '{vip[client]}'"

def routed(vpnk, client):
    n = vpnk.name[-1]
    return (
        f"ip -6 route show {vip[client]} | grep -qF 'via 2001:db8:3::1{n} '"
        f" && ip -4 route show {vip4[client]} | grep -qF 'via 10.0.3.1{n} '"
    )

def connected(vpnk, client):
    vpnk.wait_until_succeeds(holds(client))
    client.wait_until_succeeds(
        f"test $({sas} | grep -c state=ESTABLISHED) = 1"
        f" && {sas} | grep -F 'local-vips=[' | grep -F '{vip[client]}' | grep -qF '{vip4[client]}'"
    )
    intern.wait_until_succeeds(routed(vpnk, client))
    client.succeed(f"ping -c 1 -W 2 -I {vip4[client]} 10.0.3.1")

def connects(vpnk, client):
    connected(vpnk, client)
    # A new SA takes the VPNK's own range of inbound ESP SPIs, 0xn0000000 to 0xnfffffff.
    vpnk.succeed(f"{sas} | grep -F '{vip[client]}' | grep -q 'spi-in={vpnk.name[-1]}'")

def steered(vpnk, client):
    outbound = client.succeed(f"{sas} | grep -o 'spi-out=[0-9a-f]*'").strip().removeprefix("spi-out=")
    mark = 100 + int(vpnk.name[-1])
    return f"""bpftool -j map lookup pinned {sas_map} key hex {key_of_spi(outbound)} | grep -qF '"value":["0x{mark:x}",'"""

def ping(client, count):
    # A count rather than a kill, so that ping waits for the replies still under way. -I: after an address change,
    # charon's route in table 220 no longer names the client's address as its source.
    client.execute(f"ping -n -i 0.01 -c {count} -W 1 -I {vip[client]} 2001:db8:3::1 >/tmp/ping 2>&1 &")

def lost(client):
    client.wait_until_succeeds("grep -q 'packets transmitted' /tmp/ping")
    summary = re.search(r"(\d+) packets transmitted, (\d+) received", client.succeed("cat /tmp/ping"))
    assert summary, "ping printed no summary"
    sent, answered = map(int, summary.groups())
    print(f"{client.name}: {sent - answered} of {sent} pings lost, one every 10 ms")
    return sent - answered

def move(old, new, client):
    ours = client.succeed(f"{sas} | grep -o -e 'spi-in=[0-9a-f]*' -e 'spi-out=[0-9a-f]*' | cut -d= -f2").split()
    old.succeed(f"handover move {client.name} '[2001:db8:3::1{new.name[-1]}]:4712'")
    connected(new, client)
    old.fail(holds(client))
    # Nothing of the client left at old: no ESP SA, no policy, no route.
    old.fail("ip xfrm state | grep" + "".join(f" -e 'spi 0x{spi}'" for spi in ours))
    old.fail(f"ip xfrm policy | grep -F -e '{vip[client]}/' -e '{vip4[client]}/'")
    old.fail(f"ip route show table 100 | grep -F -e '{vip[client]} ' -e '{vip4[client]} '")

def holders(client):
    return [vpnk for vpnk in vpnks if vpnk.execute(holds(client))[0] == 0]

def carries_on():
    before = int(intern.succeed("stat -c %s /tmp/rx"))
    intern.wait_until_succeeds(f"test $(stat -c %s /tmp/rx) -gt {before}")
    assert intern.succeed(tcp) == connection, "client1's TCP connection did not survive"

def readdress(machine, link, old, new):
    # Else deleting the old IPv4 address takes the new one, in the same subnet and so secondary, along.
    machine.succeed(f"sysctl -w net.ipv4.conf.{link}.promote_secondaries=1")
    length = 64 if ":" in new else 24
    nodad = " nodad" if ":" in new else ""
    machine.succeed(f"ip addr add {new}/{length} dev {link}{nodad}")
    machine.succeed(f"ip addr del {old}/{length} dev {link}")

start_all()

with subtest("bgp"):
    for vpnk in vpnks:
        for session in (vpnk.name, f"{vpnk.name}_v4"):
            intern.wait_until_succeeds(f"birdc show protocols {session} | grep -q Established")

with subtest("connect"):
    for machine in (vpnk1, *clients):
        machine.wait_for_unit("strongswan-swanctl.service")
    router.wait_for_unit("steer.service")
    for client in clients:
        client.wait_until_succeeds(f"ping -c 1 -W 1 {service[outer[client]]}")
        client.succeed("swanctl --initiate --child vpn")
        connects(vpnk1, client)
    # Through its tunnel a client reaches the VPNKs' inside addresses, but not handover there.
    client1.fail("socat -u /dev/null 'TCP6:[2001:db8:3::11]:4712,connect-timeout=2'")

with subtest("tcp"):
    intern.execute("socat -u TCP6-LISTEN:5000 CREATE:/tmp/rx >/dev/null 2>&1 &")
    intern.wait_until_succeeds("ss -Hltn '( sport = :5000 )' | grep -q .")
    client1.execute(
        "socat -u SYSTEM:'while true; do date +%s.%N; sleep 0.05; done' TCP6:[2001:db8:3::1]:5000 >/dev/null 2>&1 &"
    )
    intern.wait_until_succeeds(f"{tcp} | grep -qF '[{vip[client1]}]'")
    connection = intern.succeed(tcp)

def unchanged(before):
    for client, ids in before.items():
        assert lost(client) == 0, f"{client.name} lost pings"
        assert client.succeed(spi) == ids, f"{client.name}'s SA changed"

for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
    with subtest(f"{old.name}-{new.name}"):
        # client1 over IPv6 and client4 over IPv4 keep their SAs; client2 at vpnk1 notices nothing. Their next
        # connections go to new as well, by steer_clients, which steer looks up after the SPIs: their packets keep
        # reaching old until new has their SAs.
        new.wait_for_unit("handover.service")
        before = {client: client.succeed(spi) for client in (client1, client2, client4)}
        for client in before:
            ping(client, 1000)
        time.sleep(1)
        for client in (client1, client4):
            router.succeed(steer(client, new))
            move(old, new, client)
        unchanged(before)
        # old's spis deleted their SPIs after new's had reported them.
        for client in (client1, client4):
            router.succeed(steered(new, client))
        vpnk1.succeed(holds(client2))
        intern.succeed(routed(vpnk1, client2))
        carries_on()

with subtest("refused"):
    # No handover listens there: client1 stays at vpnk1, active, and notices nothing.
    before = {client1: client1.succeed(spi)}
    ping(client1, 500)
    time.sleep(1)
    vpnk1.fail("handover move client1 '[2001:db8:3::12]:4799'")
    connected(vpnk1, client1)
    vpnk1.succeed(f"{sas} | grep -F '{vip[client1]}' | grep -q state=ESTABLISHED")
    unchanged(before)

def together(moves):
    # Each handover in a unit of its own, all started at the same time.
    when = int(vpnk1.succeed("date +%s%N")) + 2_000_000_000
    for old, client, new in moves:
        old.succeed(
            f"rm -f /tmp/move-{client.name}; systemd-run --collect -E PATH=$PATH sh -c 'while [ $(date +%s%N) -lt {when} ]; do :; done;"
            f" handover move {client.name} [2001:db8:3::1{new.name[-1]}]:4712;"
            f" echo $? > /tmp/move-{client.name}'"
        )
    for old, client, new in moves:
        old.wait_until_succeeds(f"test -s /tmp/move-{client.name}", timeout=60)
        old.succeed(f"test $(cat /tmp/move-{client.name}) = 0")
        connected(new, client)
        assert holders(client) == [new], f"{client.name} is at {[vpnk.name for vpnk in holders(client)]}"

with subtest("concurrent"):
    # vpnk1 hands client1 and client4 over at once. Then, over inside links slowed to 300 ms, vpnk2 hands client1 to
    # vpnk1 while vpnk1 hands client4 to vpnk2: neither waits for the other, and no SA ends up active twice.
    before = {client: client.succeed(spi) for client in (client1, client2, client4)}
    for client in before:
        ping(client, 3000)
    time.sleep(1)
    together([(vpnk1, client1, vpnk2), (vpnk1, client4, vpnk2)])
    move(vpnk2, vpnk1, client4)
    for vpnk in (vpnk1, vpnk2):
        vpnk.succeed("tc qdisc add dev inside root netem delay 300ms")
    together([(vpnk2, client1, vpnk1), (vpnk1, client4, vpnk2)])
    # Deleting netem drops what it holds back: first let it empty.
    for vpnk in (vpnk1, vpnk2):
        vpnk.succeed("tc qdisc change dev inside root netem delay 0ms")
    time.sleep(1)
    for vpnk in (vpnk1, vpnk2):
        vpnk.succeed("tc qdisc del dev inside root")
    move(vpnk2, vpnk1, client4)
    unchanged(before)

xfrm_errors = (
    "XfrmInStateSeqError", "XfrmInNoStates", "XfrmInTmplMismatch", "XfrmInNoPols", "XfrmOutNoStates", "XfrmOutPolDead",
    "XfrmOutPolBlock", "XfrmOutBundleGenError",
)

def xfrm(machine):
    stat = dict(line.split() for line in machine.succeed("cat /proc/net/xfrm_stat").splitlines())
    return {key: int(stat[key]) for key in xfrm_errors}

with subtest("load"):
    # 5 Mbit/s of UDP each way, into client1 and out of client4, while both go round the VPNKs: no datagram lost, no
    # packet dropped as replayed or for want of an SA or policy.
    intern.succeed("iperf3 -s -D -p 5201; iperf3 -s -D -p 5202")
    watched = (client1, client4, *vpnks)
    before = {machine: xfrm(machine) for machine in watched}
    client1.execute(f"iperf3 -c 2001:db8:3::1 -p 5201 -u -b 5M -l 1200 -t 25 -R -J -B {vip[client1]} > /tmp/down.json &")
    client4.execute(f"iperf3 -c 10.0.3.1 -p 5202 -u -b 5M -l 1200 -t 25 -J -B {vip4[client4]} > /tmp/up.json &")
    time.sleep(2)
    for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
        for client in (client1, client4):
            move(old, new, client)
    lost_datagrams = {}
    for client, direction in ((client1, "down"), (client4, "up")):
        client.wait_until_succeeds(f"grep -q '\"end\"' /tmp/{direction}.json", timeout=90)
        result = json.loads(client.succeed(f"cat /tmp/{direction}.json"))["end"]["sum"]
        print(f"{client.name}: {result['lost_packets']} of {result['packets']} datagrams lost")
        lost_datagrams[client] = result["lost_packets"]
    errors = {machine.name: {k: xfrm(machine)[k] - before[machine][k] for k in xfrm_errors} for machine in watched}
    print(f"xfrm errors: {errors}")
    assert all(not any(counts.values()) for counts in errors.values()), "packets dropped by IPsec"
    assert not any(lost_datagrams.values()), "datagrams lost"
    carries_on()

with subtest("reorder"):
    # What intern sends vpnk1 arrives 10 ms late, while client1 gets 10 Mbit/s of UDP and moves to vpnk2. vpnk1 sends
    # what still reaches it for client1 on to vpnk2 instead of encrypting it: client1 gets nothing from vpnk1 after
    # vpnk2's first packet, which it would drop as replayed.
    vpnk1.succeed(
        "ip link add ifb0 type ifb && ip link set ifb0 up && tc qdisc add dev inside handle ffff: ingress"
        " && tc filter add dev inside parent ffff: matchall action mirred egress redirect dev ifb0"
        " && tc qdisc add dev ifb0 root netem delay 10ms"
    )
    watched = (client1, vpnk1, vpnk2)
    before = {machine: xfrm(machine) for machine in watched}
    client1.execute(f"iperf3 -c 2001:db8:3::1 -p 5201 -u -b 10M -l 1200 -t 8 -R -J -B {vip[client1]} > /tmp/down.json &")
    time.sleep(2)
    move(vpnk1, vpnk2, client1)
    client1.wait_until_succeeds("grep -q '\"end\"' /tmp/down.json", timeout=60)
    result = json.loads(client1.succeed("cat /tmp/down.json"))["end"]["sum"]
    print(f"client1: {result['lost_packets']} of {result['packets']} datagrams lost")
    errors = {machine.name: {k: xfrm(machine)[k] - before[machine][k] for k in xfrm_errors} for machine in watched}
    print(f"xfrm errors: {errors}")
    vpnk1.succeed("tc qdisc change dev ifb0 root netem delay 0ms")
    time.sleep(1)
    vpnk1.succeed("tc qdisc del dev inside ingress && ip link del ifb0")
    assert all(not any(counts.values()) for counts in errors.values()), "packets dropped by IPsec"
    assert result["lost_packets"] == 0, "datagrams lost"
    move(vpnk2, vpnk1, client1)

def slow(vpnk, port, delay):
    vpnk.succeed(
        f"tc qdisc add dev inside root handle 1: prio && tc qdisc add dev inside parent 1:3 handle 30: netem delay {delay}"
        + "".join(
            f" && tc filter add dev inside parent 1: protocol {protocol} u32 match {family} {way} {port} 0xffff flowid 1:3"
            for protocol, family in (("ipv6", "ip6"), ("ip", "ip"))
            for way in ("sport", "dport")
        )
    )

def unslow(vpnk, wait):
    vpnk.succeed("tc qdisc change dev inside parent 1:3 handle 30: netem delay 0ms")
    time.sleep(wait)
    vpnk.succeed("tc qdisc del dev inside root")

with subtest("slow-bgp"):
    # vpnk1's BGP messages take 3 s to intern, which prefers vpnk1 until it withdraws: vpnk1 keeps sending client1's
    # traffic on to vpnk2 until none has come for 2 s.
    slow(vpnk1, 179, "3s")
    before = {client1: client1.succeed(spi)}
    ping(client1, 1500)
    time.sleep(1)
    move(vpnk1, vpnk2, client1)
    unchanged(before)
    unslow(vpnk1, 4)
    move(vpnk2, vpnk1, client1)

def moved(old, new, movers, others=()):
    before = {client: client.succeed(spi) for client in (*movers, *others)}
    for client in before:
        ping(client, 600)
    time.sleep(1)
    for client in movers:
        move(old, new, client)
    unchanged(before)

with subtest("roam"):
    # client1 and client4, at vpnk3, change to addresses steer's maps do not hold. steer knows their SAs by the SPIs
    # vpnk3 reported: the MOBIKE updates to the service address reach vpnk3. vpnk3 then hands them over to vpnk2 at
    # their new addresses, its commits taking 300 ms: what it sends on to vpnk2 meanwhile, vpnk2 sends there too.
    for client in (client1, client4):
        move(vpnk1, vpnk3, client)
        ping(client, 300)
    time.sleep(1)
    for client, new in ((client1, "2001:db8:1::11"), (client4, "10.0.1.41")):
        readdress(client, "uplink", address[client], new)
        client.wait_until_succeeds(
            f"{sas} | grep -qF 'local-host={new} ' && {sas} | grep -qF 'remote-host={service[outer[client]]} '"
        )
        vpnk3.succeed(holds(client))
        vpnk1.fail(holds(client))
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
    slow(vpnk3, 4712, "300ms")
    moved(vpnk3, vpnk2, (client1, client4))
    unslow(vpnk3, 1)
    carries_on()

def rekey(sa, field):
    for client in (client1, client4):
        ping(client, 500)
    time.sleep(1)
    for client in (client1, client4):
        before = client.succeed(f"{sas} | grep -o '{field}=[0-9a-f]*'").strip()
        client.succeed(f"swanctl --rekey {sa}")
        client.wait_until_succeeds(f"{sas} | grep -o '{field}=[0-9a-f]*' | grep -qvxF '{before}'")
    for client in (client1, client4):
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"

with subtest("rekey"):
    # New SPIs travel encrypted: the router learns them from spis only. Between the rekeys of the IKE and the CHILD
    # SA, vpnk2 hands client1 and client4 over to vpnk3: their CHILD SAs stem from the keys of the IKE SAs before.
    rekey("--ike vpn", "initiator-spi")
    moved(vpnk2, vpnk3, (client1, client4))
    rekey("--child vpn", "spi-in")
    for client in (client1, client4):
        vpnk3.succeed(holds(client))
    carries_on()

with subtest("vpnk-rekey"):
    # vpnk3 rekeys client1's and client4's CHILD SAs and hands them over to vpnk2 at once, while the CHILD SAs they
    # replace still take what is under way: those stay behind. vpnk2 then rekeys their IKE and CHILD SAs and hands them
    # over to vpnk3, their CHILD SAs stemming from two rekeyed IKE SAs.
    for client in (client1, client4):
        ping(client, 1500)
    time.sleep(1)
    for client in (client1, client4):
        replaced = client.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").strip()
        vpnk3.succeed(f"swanctl --rekey --child {client.name}")
        client.wait_until_succeeds(f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF '{replaced}'")
        move(vpnk3, vpnk2, client)
    for client in (client1, client4):
        for sa, field in ((f"--ike {client.name}", "initiator-spi"), (f"--child {client.name}", "spi-in")):
            replaced = client.succeed(f"{sas} | grep -o '{field}=[0-9a-f]*'").strip()
            vpnk2.succeed(f"swanctl --rekey {sa}")
            client.wait_until_succeeds(f"{sas} | grep -o '{field}=[0-9a-f]*' | grep -qvxF '{replaced}'")
        vpnk2.succeed(holds(client))
    for client in (client1, client4):
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        # The client lists the CHILD SA it replaced for 5 s more.
        client.wait_until_succeeds(f"test $({sas} | grep -o spi-in= | wc -l) = 1")
    moved(vpnk2, vpnk3, (client1, client4))
    carries_on()

with subtest("lost-answer"):
    # client1 rekeys its CHILD SA at vpnk3, whose answer to the DELETE of the CHILD SA replaced is lost. Handed over at
    # once, vpnk2 gets client1's repeated DELETE: charon, patched, answers it again, though the answer is not handed
    # over. Otherwise client1 would repeat it until it gave up, its IKE SA blocked meanwhile.
    remote = vpnk3.succeed("swanctl --list-sas --ike client1 --raw | grep -o 'remote-host=[0-9a-f:]*'").strip().split("=")[1]
    # INFORMATIONAL (37) answers (flag 0x20), behind the non-ESP marker's 4 zero bytes in UDP.
    vpnk3.succeed(
        "nft add table inet lose; nft add chain inet lose out '{ type filter hook output priority 0; }';"
        f" nft add rule inet lose out ip6 daddr {remote} udp sport 4500 '@th,240,8 == 37' '@th,248,8 & 0x20 == 0x20'"
        " counter drop"
    )
    ping(client1, 2500)
    time.sleep(1)
    client1.execute("swanctl --rekey --child vpn >/dev/null 2>&1 &")
    vpnk3.wait_until_succeeds("nft list table inet lose | grep -q 'packets [1-9]'")
    vpnk3.succeed("nft delete table inet lose")
    move(vpnk3, vpnk2, client1)
    # The next exchange waits for the DELETE's answer.
    known = client1.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").split()
    client1.succeed("swanctl --rekey --child vpn")
    client1.wait_until_succeeds(
        f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF" + "".join(f" -e {spi}" for spi in known), timeout=30
    )
    assert lost(client1) <= 50, "client1 lost more than 500 ms"
    vpnk2.succeed(holds(client1))

with subtest("forged"):
    # While the router holds client1's own IKE messages back, vpnk3 takes client1 over and, holding no answer to repeat
    # yet, gets IKE headers with its SPIs and every message ID from 300 down, garbage behind: it must take them for
    # nothing, or it ignores client1's next requests once they pass again, and client1's rekey never completes.
    raw = client1.succeed(sas)
    spis = dict(re.findall(r"(initiator|responder)-spi=([0-9a-f]+)", raw))
    local = dict(re.findall(r"(local-host)=([0-9a-f:]+)", raw))["local-host"]
    flags = "08" if "initiator=yes" in raw else "00"
    header = "".join(f"\\x{byte}" for byte in re.findall("..", spis["initiator"] + spis["responder"] + "2e2025" + flags))
    router.succeed(
        "nft add table inet hold; nft add chain inet hold forward '{ type filter hook forward priority 0; }';"
        f" nft add rule inet hold forward ip6 saddr {local} udp dport 4500 drop"
    )
    ping(client1, 1500)
    time.sleep(1)
    move(vpnk2, vpnk3, client1)
    # From client1's underlay address, past its tunnel, which takes everything from its own addresses.
    client1.succeed(
        f"for m in $(seq 300 -1 0); do printf '{header}'$(printf %08x $m | sed 's/../\\\\x&/g')'\\x00\\x00\\x00\\x5c\\x00\\x00\\x00\\x40'"
        f"$(head -c 60 /dev/zero | tr '\\0' A) | socat -u - UDP6:[{service['v6']}]:500,bind=[{local}]; done"
    )
    vpnk3.wait_until_succeeds("journalctl -u strongswan-swanctl | grep -q 'received message ID 300, expected'")
    router.succeed("nft delete table inet hold")
    known = client1.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").split()
    client1.succeed("swanctl --rekey --child vpn")
    client1.wait_until_succeeds(
        f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF" + "".join(f" -e {spi}" for spi in known), timeout=60
    )
    assert lost(client1) <= 50, "client1 lost more than 500 ms"
    vpnk3.succeed(holds(client1))

with subtest("nat"):
    # client2 and client3 come from the NAT's IPv4 address, with ESP in UDP. vpnk1 hands client3's SAs over to vpnk3,
    # client2's stay.
    moved(vpnk1, vpnk3, (client3,), (client2,))
    client3.succeed(f"{sas} | grep -qF encap=yes")
    vpnk1.succeed(holds(client2))

with subtest("nat-address"):
    # The NAT changes its address, which its clients do not notice: steer goes by the SPIs, and each VPNK follows
    # the ESP that arrives from the new address. Removing the old address drops its masquerade entries: what follows
    # leaves from the new one.
    for client in (client2, client3):
        ping(client, 500)
    time.sleep(1)
    readdress(nat, "outside", nat_address, "10.0.1.53")
    for vpnk, client in ((vpnk1, client2), (vpnk3, client3)):
        vpnk.wait_until_succeeds(f"{sas} | grep -F '{vip[client]}' | grep -qF 'remote-host=10.0.1.53 '")
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
    # vpnk3 hands client3 over to vpnk1, which sends to the NAT's new address too.
    moved(vpnk3, vpnk1, (client3,))
    vpnk1.succeed(f"{sas} | grep -F '{vip[client3]}' | grep -qF 'remote-host=10.0.1.53 '")

def fill(marks):
    for i, mark in enumerate(marks):
        router.succeed(f"bpftool map update pinned {buckets_map} key {i} 0 0 0 value {mark} 0 0 0")

with subtest("spread"):
    # New connections go by a hash of the sender's address: client1's and client4's own, the NAT's for client2 and
    # client3. Here that puts client1 at vpnk3, client4 at vpnk2, client2 and client3 at vpnk1.
    marks = [101 + i % 3 for i in range(16)]
    fill(marks)
    sources = {client1: "2001:db8:1::11", client2: "10.0.1.53", client3: "10.0.1.53", client4: "10.0.1.41"}
    for client, source in sources.items():
        holder = next(vpnk for vpnk in vpnks if vpnk.execute(holds(client))[0] == 0)
        outbound = client.succeed(f"{sas} | grep -o 'spi-out=[0-9a-f]*'").strip().removeprefix("spi-out=")
        holder.succeed(f"swanctl --terminate --ike {client.name} --force")
        connects(vpnks[marks[bucket(source)] - 101], client)
        # The holder's spis has deleted the old SA's SPI.
        router.wait_until_fails(f"bpftool map lookup pinned {sas_map} key hex {key_of_spi(outbound)}")
    carries_on()

def drain(old, into):
    # old takes no new connection, then hands its clients over to into one by one, while every client pings.
    marks[:] = [100 + int(into.name[-1]) if mark == 100 + int(old.name[-1]) else mark for mark in marks]
    fill(marks)
    moved = [client for client in clients if old.execute(holds(client))[0] == 0]
    before = {client: client.succeed(spi) for client in clients}
    ping_all(300 * (len(moved) + 1))
    for client in moved:
        move(old, into, client)
    unchanged(before)
    old.fail(f"{sas} | grep -q state=")
    return moved

def ping_all(count=1000):
    for client in clients:
        ping(client, count)
    time.sleep(1)

with subtest("drain"):
    assert drain(vpnk1, vpnk2), "vpnk1 held no client"

with subtest("rotate"):
    # Each VPNK in turn is drained into the one serviced before it, then switched off and on: every client moves
    # once, keeping its SAs.
    before = {client: client.succeed(spi) for client in clients}
    serviced = vpnk1
    for vpnk in vpnks:
        if vpnk is not vpnk1:
            drain(vpnk, serviced)
        vpnk.shutdown()
        vpnk.start()
        vpnk.wait_for_unit("spis.service")
        vpnk.wait_for_unit("handover.service")
        # On vpnk's side: intern may still hold the session from before the restart for Established.
        for session in ("intern", "intern_v4"):
            vpnk.wait_until_succeeds(f"birdc show protocols {session} | grep -q Established")
        serviced = vpnk
    for client, ids in before.items():
        assert client.succeed(spi) == ids, f"{client.name}'s SA changed"
    carries_on()

with subtest("steer-restart"):
    # steer is loaded again into the maps it left: each client keeps its VPNK.
    untouched = {client: client.succeed(spi) for client in clients}
    ping_all()
    router.succeed("systemctl restart steer.service")
    for client, before in untouched.items():
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        assert client.succeed(spi) == before, f"{client.name}'s SA changed"

with subtest("router-crash"):
    # The router comes back with empty maps. Each spis learns so from a TCP keepalive, starts over and reports its
    # SAs again: every client reaches intern through its old SA, client1 at vpnk2, past the default to vpnk1.
    untouched = {client: client.succeed(spi) for client in clients}
    vpnk2.succeed(holds(client1))
    router.crash()
    router.start()
    router.wait_for_unit("steer.service")
    for client, before in untouched.items():
        client.wait_until_succeeds(f"ping -c 1 -W 1 -I {vip[client]} 2001:db8:3::1", timeout=120)
        client.wait_until_succeeds(f"ping -c 1 -W 1 -I {vip4[client]} 10.0.3.1", timeout=120)
        assert client.succeed(spi) == before, f"{client.name}'s SA changed"
