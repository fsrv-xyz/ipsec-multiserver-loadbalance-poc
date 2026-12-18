import ipaddress
import re
import struct
import time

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

def listed(client):
    # A VPNK's line for the client's IKE SA: by its tunnel address, or by name for a route-based client, which has none.
    if client in routed_clients:
        return f"{sas} --ike {client.name}"
    return f"{sas} | grep -F '{vip[client]}'"

def holds(client):
    return f"{listed(client)} | grep -q uniqueid="

def if_id(vpnk, client):
    return 10 * int(vpnk.name[-1]) + 1 + sorted(c.name for c in routed_clients).index(client.name)

def routed(vpnk, client):
    n = vpnk.name[-1]
    return (
        f"ip -6 route show {net[client]} | grep -qF 'via 2001:db8:3::1{n} '"
        f" && ip -4 route show {net4[client]} | grep -qF 'via 10.0.3.1{n} '"
    )

def connected(vpnk, client):
    vpnk.wait_until_succeeds(holds(client))
    own = "" if client in routed_clients else (
        f" && {sas} | grep -F 'local-vips=[' | grep -F '{vip[client]}' | grep -qF '{vip4[client]}'"
    )
    client.wait_until_succeeds(f"test $({sas} | grep -c state=ESTABLISHED) = 1" + own)
    intern.wait_until_succeeds(routed(vpnk, client))
    client.succeed(f"ping -c 1 -W 2 -I {vip4[client]} 10.0.3.1")

def connects(vpnk, client):
    connected(vpnk, client)
    # A new SA takes the VPNK's own range of inbound ESP SPIs, 0xn0000000 to 0xnfffffff.
    vpnk.succeed(f"{listed(client)} | grep -q 'spi-in={vpnk.name[-1]}'")

def steered(vpnk, client):
    outbound = client.succeed(f"{sas} | grep -o 'spi-out=[0-9a-f]*'").strip().removeprefix("spi-out=")
    mark = 100 + int(vpnk.name[-1])
    return f"""bpftool -j map lookup pinned {sas_map} key hex {key_of_spi(outbound)} | grep -qF '"value":["0x{mark:x}",'"""

def ping(client, count, family=6):
    # A count rather than a kill, so that ping waits for the replies still under way. -I: after an address change,
    # charon's route in table 220 no longer names the client's address as its source.
    source, target = (vip[client], "2001:db8:3::1") if family == 6 else (vip4[client], "10.0.3.1")
    client.execute(f"ping -n -i 0.01 -c {count} -W 1 -I {source} {target} >/tmp/ping{family} 2>&1 &")

def lost(client, family=6):
    client.wait_until_succeeds(f"grep -q 'packets transmitted' /tmp/ping{family}")
    output = client.succeed(f"cat /tmp/ping{family}")
    summary = re.search(r"(\d+) packets transmitted, (\d+) received", output)
    assert summary, f"ping printed no summary: {output[-400:]!r}"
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
    if client in routed_clients:
        old.fail(f"ip xfrm policy | grep -qw 'if_id {hex(if_id(old, client))}'")
    else:
        old.fail(f"ip xfrm policy | grep -F -e '{vip[client]}/' -e '{vip4[client]}/'")
    old.fail(f"ip route show table 100 | grep -F -e '{net[client]} ' -e '{net4[client]} '")

def begin(old, client, new):
    old.succeed(
        f"rm -f /tmp/move; systemd-run --collect -E PATH=$PATH sh -c"
        f" 'handover move {client.name} [2001:db8:3::1{new.name[-1]}]:4712 >/tmp/move 2>&1; echo $? >>/tmp/move'"
    )

def ended(old):
    old.wait_until_succeeds("test -s /tmp/move && tail -1 /tmp/move | grep -qx '[0-9]*'", timeout=120)
    return int(old.succeed("tail -1 /tmp/move"))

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

def unchanged(before):
    for client, ids in before.items():
        assert lost(client) == 0, f"{client.name} lost pings"
        assert client.succeed(spi) == ids, f"{client.name}'s SA changed"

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

xfrm_errors = (
    "XfrmInStateSeqError", "XfrmInNoStates", "XfrmInTmplMismatch", "XfrmInNoPols", "XfrmOutNoStates", "XfrmOutPolDead",
    "XfrmOutPolBlock", "XfrmOutBundleGenError",
)

def xfrm(machine):
    stat = dict(line.split() for line in machine.succeed("cat /proc/net/xfrm_stat").splitlines())
    return {key: int(stat[key]) for key in xfrm_errors}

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

def restore(vpnk):
    # Swapping the root qdisc drops what the device sends meanwhile: only once the pings are through.
    vpnk.succeed("tc qdisc del dev inside root")

def moved(old, new, movers, others=()):
    before = {client: client.succeed(spi) for client in (*movers, *others)}
    for client in before:
        ping(client, 600)
    time.sleep(1)
    for client in movers:
        move(old, new, client)
    unchanged(before)

def fill(marks):
    for i, mark in enumerate(marks):
        router.succeed(f"bpftool map update pinned {buckets_map} key {i} 0 0 0 value {mark} 0 0 0")

def ping_all(count=1000):
    for client in clients:
        ping(client, count)
    time.sleep(1)
