with subtest("tcp-load"):
    # TCP as fast as it goes, down to client1 and up from client4, while both go round the VPNKs: both connections
    # last, and no packet is dropped for want of an SA or policy. A ping would share the ESP flow with the TCP data, and
    # be dropped with it: the connections show the reach. What the source still had queued toward the router when the
    # target's first packets came, a client may drop as replayed (see the README's limits).
    intern.succeed("iperf3 -s -D -p 5201; iperf3 -s -D -p 5202")
    watched = (client1, client4, *vpnks)
    before = {machine: xfrm(machine) for machine in watched}
    client1.execute(f"iperf3 -c 2001:db8:3::1 -p 5201 -t 25 -R -J -B {vip[client1]} > /tmp/down.json &")
    client4.execute(f"iperf3 -c 10.0.3.1 -p 5202 -t 25 -J -B {vip4[client4]} > /tmp/up.json &")
    time.sleep(2)
    for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
        for client in (client1, client4):
            old.succeed(f"handover move {client.name} '[2001:db8:3::1{new.name[-1]}]:4712'")
            new.succeed(holds(client))
            old.fail(holds(client))
            replayed = xfrm(client)["XfrmInStateSeqError"] - before[client]["XfrmInStateSeqError"]
            print(f"{client.name} to {new.name}: {replayed} dropped as replayed so far")
    for client, direction in ((client1, "down"), (client4, "up")):
        client.wait_until_succeeds(f"grep -q '\"end\"' /tmp/{direction}.json", timeout=90)
        result = json.loads(client.succeed(f"cat /tmp/{direction}.json"))
        assert "error" not in result, f"{client.name}: {result.get('error')}"
        sent = result["end"]["sum_sent"]
        print(f"{client.name}: {sent['bits_per_second'] / 1e6:.0f} Mbit/s, {sent.get('retransmits')} retransmits")
    errors = {machine.name: {k: xfrm(machine)[k] - before[machine][k] for k in xfrm_errors} for machine in watched}
    print(f"xfrm errors: {errors}")
    for client in (client1, client4):
        replayed = errors[client.name].pop("XfrmInStateSeqError")
        assert replayed <= 100, f"{client.name} dropped {replayed} packets as replayed"
    assert all(not any(counts.values()) for counts in errors.values()), "packets dropped by IPsec"

with subtest("many"):
    # vpnk1 hands all four clients over at once, to vpnk2 and vpnk3, and they hand them back at once.
    before = {client: client.succeed(spi) for client in clients}
    ping_all(2000)
    together([(vpnk1, client1, vpnk2), (vpnk1, client2, vpnk3), (vpnk1, client3, vpnk2), (vpnk1, client4, vpnk3)])
    together([(vpnk2, client1, vpnk1), (vpnk3, client2, vpnk1), (vpnk2, client3, vpnk1), (vpnk3, client4, vpnk1)])
    unchanged(before)

with subtest("libreswan"):
    # client5 runs libreswan: vpnk1 hands it over to vpnk2, vpnk3 and back, and it keeps its SAs and loses no ping. Its
    # liveness checks go on with the target.
    vpnk1.wait_until_succeeds(f"{sas} | grep -F '{vip4[client5]}' | grep -q state=ESTABLISHED", timeout=120)
    client5.wait_until_succeeds(f"ping -c 1 -W 1 -I {vip4[client5]} 10.0.3.1")
    states = "ip xfrm state | grep -o 'spi 0x[0-9a-f]*' | sort"
    before = client5.succeed(states)
    ping(client5, 3000, 4)
    time.sleep(1)
    for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
        old.succeed(f"handover move client5 '[2001:db8:3::1{new.name[-1]}]:4712'")
        new.succeed(f"{sas} | grep -F '{vip4[client5]}' | grep -q state=ESTABLISHED")
        intern.wait_until_succeeds(f"ip -4 route show {vip4[client5]} | grep -qF 'via 10.0.3.1{new.name[-1]} '")
    assert lost(client5, 4) == 0, "client5 lost pings"
    assert client5.succeed(states) == before, "client5's SA changed"
    # IKE carries on with the last target: it rekeys client5's CHILD SA, then its IKE SA.
    for kind, field in (("child", "spi-in"), ("ike", "initiator-spi")):
        ids = f"{sas} | grep -F '{vip4[client5]}' | grep -o '{field}=[0-9a-f]*'"
        rekeyed = vpnk1.succeed(ids).strip()
        vpnk1.succeed(f"swanctl --rekey --{kind} client5")
        vpnk1.wait_until_succeeds(f"{ids} | grep -qvxF '{rekeyed}'", timeout=30)
    client5.succeed(f"ping -c 1 -W 2 -I {vip4[client5]} 10.0.3.1")

with subtest("target-down"):
    # vpnk3's charon is stopped: the handover fails, and client1 stays at vpnk1, active, noticing nothing.
    vpnk3.succeed("systemctl stop strongswan-swanctl")
    before = {client1: client1.succeed(spi)}
    ping(client1, 800)
    time.sleep(1)
    vpnk1.fail("handover move client1 '[2001:db8:3::13]:4712'")
    connected(vpnk1, client1)
    vpnk1.succeed(f"{sas} | grep -F '{vip[client1]}' | grep -q state=ESTABLISHED")
    unchanged(before)
    vpnk3.succeed("systemctl start strongswan-swanctl")
    vpnk3.wait_for_unit("strongswan-swanctl.service")

with subtest("no-ready"):
    # vpnk2 takes the transfer, but its answers never leave: vpnk1 gives up after 30 s and keeps client1, active, and
    # vpnk2 deletes its copy. Only its answers carry data from port 4712; the handshake passes.
    vpnk2.succeed(
        "nft add table inet hold; nft add chain inet hold out '{ type filter hook output priority 0; }';"
        " nft add rule inet hold out tcp sport 4712 ip6 length gt 40 drop"
    )
    before = {client1: client1.succeed(spi)}
    ping(client1, 4000)
    time.sleep(1)
    vpnk1.fail("handover move client1 '[2001:db8:3::12]:4712'")
    vpnk2.wait_until_fails(holds(client1))
    vpnk2.succeed("nft delete table inet hold")
    vpnk2.fail(f"ip xfrm policy | grep -F -e '{vip[client1]}/' -e '{vip4[client1]}/'")
    connected(vpnk1, client1)
    unchanged(before)

def begin(old, client, new):
    old.succeed(
        f"rm -f /tmp/move; systemd-run --collect -E PATH=$PATH sh -c"
        f" 'handover move {client.name} [2001:db8:3::1{new.name[-1]}]:4712 >/tmp/move 2>&1; echo $? >>/tmp/move'"
    )

def ended(old):
    old.wait_until_succeeds("test -s /tmp/move && tail -1 /tmp/move | grep -qx '[0-9]*'", timeout=120)
    return int(old.succeed("tail -1 /tmp/move"))

def mute(vpnk, port):
    # Drops the data vpnk sends on its handover connection that has port at one end; segments without data pass. The
    # commit is too short to tell by the length.
    vpnk.succeed(
        "nft add table inet mute; nft add chain inet mute out '{ type filter hook output priority 0; }';"
        f" nft add rule inet mute out tcp sport {port} tcp flags \\& psh == psh drop;"
        f" nft add rule inet mute out tcp dport {port} tcp flags \\& psh == psh drop"
    )

def connection_port(vpnk):
    # The source's end of the handover connection between source and target, as vpnk sees it.
    ends = vpnk.succeed("ss -Htn state established '( sport = :4712 or dport = :4712 )' | awk '{print $3, $4}'").split()
    return next(end.rsplit(":", 1)[1] for end in ends if not end.endswith(":4712"))

def gone(vpnk, client, ours):
    vpnk.fail(holds(client))
    vpnk.fail("ip xfrm state | grep" + "".join(f" -e 'spi 0x{spi}'" for spi in ours))
    vpnk.fail(f"ip xfrm policy | grep -F -e '{vip[client]}/' -e '{vip4[client]}/'")
    vpnk.fail(f"ip route show table 100 | grep -F -e '{vip[client]} ' -e '{vip4[client]} '")
    vpnk.fail("ip -6 route show table 210 | grep -q . || ip -4 route show table 210 | grep -q .")

def spis_of(client):
    return client.succeed(f"{sas} | grep -o -e 'spi-in=[0-9a-f]*' -e 'spi-out=[0-9a-f]*' | cut -d= -f2").split()

with subtest("lost-commit-answer"):
    # vpnk2's answer to vpnk1's commit is lost: vpnk1 asks vpnk2 on a new connection whether it took client1 and, told
    # so, finishes the handover. vpnk1's commit takes 2 s, for the answer to be muted before.
    slow(vpnk1, 4712, "2s")
    before = {client1: client1.succeed(spi)}
    ours = spis_of(client1)
    ping(client1, 5000)
    time.sleep(1)
    begin(vpnk1, client1, vpnk2)
    vpnk1.wait_until_succeeds("ip -6 route show table 210 | grep -q .")
    mute(vpnk2, connection_port(vpnk2))
    unslow(vpnk1, 3)
    assert ended(vpnk1) == 0, vpnk1.succeed("cat /tmp/move")
    vpnk2.succeed("nft delete table inet mute")
    connected(vpnk2, client1)
    gone(vpnk1, client1, ours)
    unchanged(before)

with subtest("handed-on-before-asked"):
    # vpnk2's answer to vpnk1's commit is lost, and before vpnk1 asks, vpnk2 hands client1 on to vpnk3: vpnk2 still
    # answers that it took client1, and vpnk1 finishes. client1 ends up active at vpnk3 alone.
    move(vpnk2, vpnk1, client1)
    slow(vpnk1, 4712, "2s")
    before = {client1: client1.succeed(spi)}
    ours = spis_of(client1)
    ping(client1, 5000)
    time.sleep(1)
    begin(vpnk1, client1, vpnk2)
    vpnk1.wait_until_succeeds("ip -6 route show table 210 | grep -q .")
    mute(vpnk2, connection_port(vpnk2))
    unslow(vpnk1, 3)
    vpnk2.wait_until_succeeds(f"{sas} | grep -F '{vip[client1]}' | grep -q state=ESTABLISHED")
    vpnk2.succeed("handover move client1 '[2001:db8:3::13]:4712'")
    assert ended(vpnk1) == 0, vpnk1.succeed("cat /tmp/move")
    vpnk2.succeed("nft delete table inet mute")
    assert holders(client1) == [vpnk3], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
    connected(vpnk3, client1)
    gone(vpnk1, client1, ours)
    unchanged(before)
    move(vpnk3, vpnk2, client1)

with subtest("target-restart"):
    # vpnk3's answer to vpnk2's commit is lost, and its handover is killed once it activated client1: started over, it
    # answers vpnk2's question from what it kept, that it took client1, and vpnk2 finishes.
    slow(vpnk2, 4712, "2s")
    before = {client1: client1.succeed(spi)}
    ours = spis_of(client1)
    initiator = client1.succeed(f"{sas} | grep -o 'initiator-spi=[0-9a-f]*' | cut -d= -f2").strip()
    ping(client1, 5000)
    time.sleep(1)
    begin(vpnk2, client1, vpnk3)
    vpnk2.wait_until_succeeds("ip -6 route show table 210 | grep -q .")
    mute(vpnk3, connection_port(vpnk3))
    unslow(vpnk2, 3)
    vpnk3.wait_until_succeeds(f"grep -qF {initiator} /run/handover/took")
    vpnk3.succeed("systemctl kill -s KILL handover")
    assert ended(vpnk2) == 0, vpnk2.succeed("cat /tmp/move")
    vpnk3.succeed("nft delete table inet mute")
    connected(vpnk3, client1)
    gone(vpnk2, client1, ours)
    unchanged(before)
    move(vpnk3, vpnk2, client1)

with subtest("lost-commit"):
    # vpnk2's commit never reaches vpnk3: vpnk3 drops its copy, and vpnk2, told so, keeps client1, active. vpnk3's
    # answer that it is ready takes 2 s, for the commit to be muted before.
    slow(vpnk3, 4712, "2s")
    before = {client1: client1.succeed(spi)}
    ping(client1, 6000)
    time.sleep(1)
    begin(vpnk2, client1, vpnk3)
    vpnk3.wait_until_succeeds(f"{sas} | grep -F '{vip[client1]}' | grep -q state=PASSIVE")
    mute(vpnk2, connection_port(vpnk2))
    unslow(vpnk3, 3)
    assert ended(vpnk2) != 0, "vpnk2 handed client1 over"
    vpnk2.succeed("nft delete table inet mute")
    vpnk3.wait_until_fails(holds(client1))
    connected(vpnk2, client1)
    vpnk2.succeed(f"{sas} | grep -F '{vip[client1]}' | grep -q state=ESTABLISHED")
    vpnk2.fail("ip -6 route show table 210 | grep -q .")
    unchanged(before)

with subtest("two-children"):
    # client1 has a second CHILD SA, for intern's IPv6 address alone: vpnk2 hands both over, and the pings through
    # either lose nothing. Once the second goes, the first carries on.
    client1.succeed("swanctl --initiate --child extra")
    before = client1.succeed(spi)
    assert before.count("spi-in=") == 2, before
    for family in (6, 4):
        ping(client1, 1000, family)
    time.sleep(1)
    move(vpnk2, vpnk3, client1)
    for family in (6, 4):
        assert lost(client1, family) == 0, f"client1 lost IPv{family} pings"
    assert client1.succeed(spi) == before, "client1's SA changed"
    client1.succeed("swanctl --terminate --child extra")
    connected(vpnk3, client1)
    client1.succeed(f"ping -c 1 -W 2 -I {vip[client1]} 2001:db8:3::1")

with subtest("esn"):
    # client1 adds a CHILD SA with extended sequence numbers, which handover does not carry: vpnk3 refuses to hand
    # client1 over, and client1 stays, active. Without it, client1 moves.
    client1.succeed("swanctl --initiate --child esn")
    vpnk3.succeed("ip xfrm state | grep -q esn")
    before = {client1: client1.succeed(spi)}
    ping(client1, 500)
    time.sleep(1)
    vpnk3.fail("handover move client1 '[2001:db8:3::11]:4712'")
    vpnk3.succeed(f"{sas} | grep -F '{vip[client1]}' | grep -q state=ESTABLISHED")
    unchanged(before)
    client1.succeed("swanctl --terminate --child esn")
    moved(vpnk3, vpnk1, (client1,))

with subtest("roam-back"):
    # client1 moves to another address and back before vpnk1 hands it over, the commit taking 300 ms: vpnk2 sends what
    # comes through the detour to where client1 is.
    for old, new in (("2001:db8:1::10", "2001:db8:1::12"), ("2001:db8:1::12", "2001:db8:1::10")):
        readdress(client1, "uplink", old, new)
        client1.wait_until_succeeds(f"{sas} | grep -qF 'local-host={new} '")
        vpnk1.wait_until_succeeds(f"{sas} | grep -F '{vip[client1]}' | grep -qF 'remote-host={new} '")
    slow(vpnk1, 4712, "300ms")
    moved(vpnk1, vpnk2, (client1,))
    unslow(vpnk1, 1)

def reauth(client):
    ike = client.succeed(f"{sas} | grep -o 'initiator-spi=[0-9a-f]*'").strip()
    client.succeed("swanctl --rekey --ike vpn --reauth")
    # Until the old IKE SA is gone, not only no longer established.
    client.wait_until_succeeds(f"test \"$({sas} | grep -o 'initiator-spi=[0-9a-f]*')\" != '{ike}'")
    client.wait_until_succeeds(f"test $({sas} | grep -o 'initiator-spi=' | wc -l) = 1")

def steer_nat(vpnk):
    # client2 and client3 come from the NAT's addresses.
    for family in ("v6", "v4"):
        router.succeed(f"bpftool map update pinned {clients_map} key hex {key(nat_address[family])} value {100 + int(vpnk.name[-1])} 0 0 0")

with subtest("auth"):
    # client2 authenticates by certificate and client3, behind the NAT over IPv6 with ESP in UDP, by EAP. vpnk1 hands
    # them over to vpnk3, and they authenticate anew with vpnk3, where steer_clients then sends their new connections.
    # strongSwan's client loses a few pings as it authenticates anew, also where nothing was handed over.
    client3.succeed(f"{sas} | grep -qF encap=yes")
    moved(vpnk1, vpnk3, (client2, client3))
    steer_nat(vpnk3)
    for client in (client2, client3):
        ping(client, 1000)
        time.sleep(1)
        reauth(client)
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        assert holders(client) == [vpnk3], f"{client.name} is at {[vpnk.name for vpnk in holders(client)]}"
    moved(vpnk3, vpnk2, (client2, client3))

with subtest("reauth"):
    # client1 authenticates anew at vpnk2, where steer_clients sends its new connections: its new SAs come up before
    # the old ones go, and vpnk2 keeps client1's routes. vpnk2 saw the new SAs begin and can hand them over.
    router.succeed(steer(client1, vpnk2))
    ping(client1, 1000)
    time.sleep(1)
    reauth(client1)
    assert lost(client1) <= 50, "client1 lost more than 500 ms"
    assert holders(client1) == [vpnk2], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
    intern.succeed(routed(vpnk2, client1))
    moved(vpnk2, vpnk3, (client1,))

with subtest("reauth-elsewhere"):
    # client1, at vpnk3, authenticates anew while steer_clients sends its new connections to vpnk2: its new SAs come up
    # there, and vpnk3 deletes the old ones, keeping nothing of client1. Until BGP has followed, pings are lost.
    ours = spis_of(client1)
    ping(client1, 1000)
    time.sleep(1)
    reauth(client1)
    assert lost(client1) <= 200, "client1 lost more than 2 s"
    assert holders(client1) == [vpnk2], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
    intern.wait_until_succeeds(routed(vpnk2, client1))
    gone(vpnk3, client1, ours)

with subtest("handover-restart"):
    # handover on vpnk2 stands still while client1 rekeys its CHILD SA, then starts over: it takes up its record of
    # client1's SAs and the rekey's messages, which the socket kept, and hands client1 over.
    vpnk2.succeed("systemctl kill -s STOP handover")
    replaced = client1.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").strip()
    client1.succeed("swanctl --rekey --child vpn")
    client1.wait_until_succeeds(f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF '{replaced}'")
    client1.wait_until_succeeds(f"test $({sas} | grep -o spi-in= | wc -l) = 1")
    vpnk2.succeed("systemctl restart handover")
    vpnk2.wait_until_succeeds("ss -Hlx | grep -qF /run/handover.sock")
    moved(vpnk2, vpnk3, (client1,))

with subtest("soak"):
    # client1 rekeys its CHILD SA every 3 s and every fourth time its IKE SA, while it goes between vpnk1 and vpnk2
    # twelve times, steer_clients following it: each handover waits out a rekey, and the record grows by the IKE SAs
    # rekeyed. Afterwards client1 has one IKE SA, at one VPNK, and no VPNK keeps a passive one.
    client1.succeed(
        "systemd-run --unit rekeys -E PATH=$PATH sh -c 'i=0; while sleep 3; do i=$((i + 1));"
        " if [ $((i % 4)) = 0 ]; then swanctl --rekey --ike vpn; else swanctl --rekey --child vpn; fi; done'"
    )
    ping(client1, 6000)
    old = vpnk3
    for i in range(12):
        new = vpnk1 if i % 2 == 0 else vpnk2
        old.succeed(f"handover move client1 '[2001:db8:3::1{new.name[-1]}]:4712'")
        router.succeed(steer(client1, new))
        old = new
    client1.succeed("systemctl stop rekeys")
    # New SPIs reach the VPNK that chose them by their label, wherever steer_clients points: none lost in a local run.
    assert lost(client1) <= 10, "client1 lost more than 100 ms"
    client1.wait_until_succeeds(f"test $({sas} | grep -c state=ESTABLISHED) = 1")
    assert holders(client1) == [vpnk2], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
    for vpnk in vpnks:
        vpnk.fail(f"{sas} | grep -q state=PASSIVE")
    client1.fail("journalctl -u strongswan-swanctl | grep -qi 'giving up'")

with subtest("collision"):
    # client1 and vpnk2 rekey client1's CHILD SA at the same time, client1's packets taking 200 ms so that the requests
    # cross, and vpnk2 hands client1 over to vpnk3 right after: the handover waits for the rekeys to settle, and
    # client1 ends up with one CHILD SA, at vpnk3.
    since = {machine: machine.succeed("date +%s").strip() for machine in (client1, vpnk2)}
    client1.succeed("tc qdisc add dev uplink root netem delay 200ms")
    ping(client1, 1500)
    time.sleep(1)
    replaced = client1.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").strip()
    client1.execute("swanctl --rekey --child vpn >/dev/null 2>&1 &")
    vpnk2.execute("swanctl --rekey --child client1 >/dev/null 2>&1 &")
    vpnk2.succeed("handover move client1 '[2001:db8:3::13]:4712'")
    client1.wait_until_succeeds(f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF '{replaced}'")
    client1.wait_until_succeeds(f"test $({sas} | grep -o spi-in= | wc -l) = 1")
    assert holders(client1) == [vpnk3], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
    assert lost(client1) <= 50, "client1 lost more than 500 ms"
    client1.succeed("tc qdisc change dev uplink root netem delay 0ms")
    time.sleep(1)
    client1.succeed("tc qdisc del dev uplink root")
    assert any(
        machine.execute(f"journalctl -u strongswan-swanctl --since @{at} | grep -q 'CHILD_SA rekey collision'")[0] == 0
        for machine, at in since.items()
    ), "the rekeys did not collide"
    move(vpnk3, vpnk2, client1)

with subtest("source-crash"):
    # vpnk3 crashes after it handed client4 over to vpnk1, before it deleted its copy: client4 keeps its SAs at vpnk1.
    # vpnk3 holds no other client, whose SAs would be gone with it.
    move(vpnk1, vpnk3, client4)
    vpnk3.fail(f"{sas} | grep -F -v '{vip[client4]}' | grep -q state=ESTABLISHED")
    before = {client4: client4.succeed(spi)}
    ping(client4, 1500)
    time.sleep(1)
    begin(vpnk3, client4, vpnk1)
    # Once vpnk3 has taken its routes down after the commit, and the router sends client4's packets to vpnk1: intern
    # prefers vpnk1 as soon as it announces client4.
    vpnk3.wait_until_fails(f"ip route show table 100 | grep -F '{vip4[client4]} '")
    router.wait_until_succeeds(steered(vpnk1, client4))
    intern.wait_until_succeeds(routed(vpnk1, client4))
    vpnk3.crash()
    unchanged(before)
    vpnk1.succeed(f"{sas} | grep -F '{vip[client4]}' | grep -q state=ESTABLISHED")
    vpnk2.fail(holds(client4))
    vpnk3.start()
    vpnk3.wait_for_unit("handover.service")
    for session in ("intern", "intern_v4"):
        vpnk3.wait_until_succeeds(f"birdc show protocols {session} | grep -q Established")
    vpnk3.fail(holds(client4))
