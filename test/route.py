# The address the router sees each client's packets come from.
source = {client1: address[client1], client4: nat_address["v4"]}

def steer_to(vpnk, *movers):
    for client in movers:
        mark = 100 + int(vpnk.name[-1])
        router.succeed(f"bpftool map update pinned {clients_map} key hex {key(source[client])} value {mark} 0 0 0")

def fresh(vpnk, client):
    # vpnk rekeys the client's CHILD SA: its next rekey comes 27 to 30 s later, or that long after a handover.
    replaced = client.succeed(f"{sas} | grep -o 'spi-in=[0-9a-f]*'").strip()
    vpnk.succeed(f"swanctl --rekey --child {client.name}")
    client.wait_until_succeeds(f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF '{replaced}'")
    client.wait_until_succeeds(f"test $({sas} | grep -o spi-in= | wc -l) = 1")

def field(client, name):
    return client.succeed(f"{sas} | grep -o '{name}=[0-9a-f]*'").strip()

def reconnect(client):
    # The client starts over without a word to its VPNK: its DELETE is lost, as when it crashed. The next packet of its
    # keepalive into the XFRM interface sets the SA up anew.
    client.succeed("tc qdisc add dev uplink root netem loss 100%")
    client.succeed("systemctl stop strongswan-swanctl")
    client.succeed("tc qdisc del dev uplink root")
    client.succeed("systemctl start strongswan-swanctl")
    client.wait_until_succeeds(f"{sas} | grep -q state=ESTABLISHED")

with subtest("no-default"):
    # The SAs' selectors cover everything; intern learns the clients' networks only.
    for family in ("-4", "-6"):
        intern.fail(f"ip {family} route show default | grep -q .")

for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
    with subtest(f"{old.name}-{new.name}"):
        # Both clients go to new, both on one VPNK before and after, their policies told apart by if_id alone; their
        # next connections follow. A rekey of the VPNK's own first, for none to come during the handovers.
        new.wait_for_unit("handover.service")
        for client in clients:
            fresh(old, client)
        before = {client: client.succeed(spi) for client in clients}
        for client in clients:
            ping(client, 1000)
        time.sleep(1)
        for client in clients:
            steer_to(new, client)
            move(old, new, client)
        unchanged(before)
        for client in clients:
            router.succeed(steered(new, client))
        carries_on()

with subtest("expiry"):
    # The target sets the CHILD SAs up anew, their lifetimes from the start: the VPNK rekeys them 27 to 30 s after a
    # handover. Stays of 40 s see one rekey at each VPNK. A VPNK keeps the reauthentications it scheduled while it held
    # the client before, the first due of which may come during a stay.
    for old, new in ((vpnk1, vpnk2), (vpnk2, vpnk3), (vpnk3, vpnk1)):
        for client in clients:
            ping(client, 4000)
        time.sleep(1)
        for client in clients:
            steer_to(new, client)
            move(old, new, client)
        child = {client: field(client, "spi-in") for client in clients}
        for client in clients:
            client.wait_until_succeeds(f"{sas} | grep -o 'spi-in=[0-9a-f]*' | grep -qvxF '{child[client]}'", timeout=40)
        for client in clients:
            assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
            client.wait_until_succeeds(f"test $({sas} | grep -c state=) = 1")
            assert holders(client) == [new], f"{client.name} is at {[vpnk.name for vpnk in holders(client)]}"

with subtest("vpnk-reauth"):
    # Both clients stay at vpnk2 for 2.5 min while steer_clients sends them to vpnk1: vpnk2 authenticates them anew
    # 108 to 120 s after the handover at the latest, initiating the new IKE SAs. Their packets reach vpnk2 by the label
    # of its SPIs.
    steer_to(vpnk1, *clients)
    ike = {client: field(client, "initiator-spi") for client in clients}
    for client in clients:
        ping(client, 15000)
    time.sleep(1)
    for client in clients:
        move(vpnk1, vpnk2, client)
    for client in clients:
        client.wait_until_succeeds(f"{sas} | grep -o 'initiator-spi=[0-9a-f]*' | grep -qvxF '{ike[client]}'", timeout=180)
        client.wait_until_succeeds(f"test $({sas} | grep -c state=) = 1")
        client.succeed(f"{sas} | grep -q 'initiator-spi=2'")
        client.fail(f"{sas} | grep -q initiator=yes")
    for client in clients:
        assert lost(client) <= 50, f"{client.name} lost more than 500 ms"
        assert holders(client) == [vpnk2], f"{client.name} is at {[vpnk.name for vpnk in holders(client)]}"
    carries_on()

with subtest("inactivity"):
    # vpnk2 hands client4 over to vpnk3, and client4 sends nothing more: vpnk3 deletes the CHILD SA it took after 10 s
    # without traffic, before the first rekey at 27 s at the earliest. client4's next packet sets one up anew.
    fresh(vpnk2, client4)
    client4.succeed("systemctl stop keepalive")
    steer_to(vpnk3, client4)
    child = field(client4, "spi-in")
    move(vpnk2, vpnk3, client4)
    start = time.monotonic()
    assert field(client4, "spi-in") == child, "client4's CHILD SA changed"
    vpnk3.wait_until_fails(f"{listed(client4)} | grep -q spi-in=", timeout=60)
    after = time.monotonic() - start
    print(f"vpnk3 deleted client4's CHILD SA {after:.0f} s after the handover")
    assert after < 25, "vpnk3 did not delete client4's CHILD SA for inactivity"
    client4.succeed(f"systemd-run --collect --unit keepalive ping -i 1 -I {vip[client4]} 2001:db8:3::1")
    connected(vpnk3, client4)

with subtest("break-before-make"):
    # client4 authenticates anew as production's client package does on strongSwan before 6.0: it deletes its IKE SA
    # before it sets up the new one, at vpnk3, where steer_clients sends it. The pings in between are lost.
    ike = field(client4, "initiator-spi")
    ping(client4, 1000)
    time.sleep(1)
    client4.succeed("swanctl --rekey --ike vpn --reauth")
    client4.wait_until_succeeds(f"{sas} | grep -o 'initiator-spi=[0-9a-f]*' | grep -qvxF '{ike}'")
    print(f"client4 lost {lost(client4)} pings authenticating anew break-before-make")
    connected(vpnk3, client4)
    assert holders(client4) == [vpnk3], f"client4 is at {[vpnk.name for vpnk in holders(client4)]}"

with subtest("reconnect-elsewhere"):
    # client1 starts over without a DELETE and connects to vpnk3, where steer_clients sends it now. vpnk1 keeps the
    # old SA until DPD finds client1 gone, after 50 s; until then both announce client1's networks. Should vpnk1's
    # reauthentication come due before, client1 takes its new IKE SA as responder and holds SAs at two VPNKs: the move
    # to vpnk1 first puts it 108 s out.
    steer_to(vpnk1, client1)
    move(vpnk2, vpnk1, client1)
    steer_to(vpnk3, client1)
    reconnect(client1)
    start = time.monotonic()
    vpnk3.wait_until_succeeds(holds(client1))
    vpnk1.wait_until_fails(holds(client1), timeout=100)
    print(f"vpnk1 dropped client1's old SA {time.monotonic() - start:.0f} s after client1 connected anew")
    connected(vpnk3, client1)
    assert holders(client1) == [vpnk3], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"

with subtest("reconnect-at-source"):
    # client1 starts over without a DELETE while vpnk3 hands it over to vpnk1, and connects to vpnk3 again: its
    # INITIAL_CONTACT has vpnk3 delete the passive copy. The handover fails, and vpnk3 drops its detour, which would
    # take the new SA's traffic to vpnk1, and keeps the new SA. vpnk1 activated the copy, which DPD clears there.
    slow(vpnk3, 4712, "3s")
    begin(vpnk3, client1, vpnk1)
    vpnk3.wait_until_succeeds(f"{listed(client1)} | grep -q state=PASSIVE")
    reconnect(client1)
    assert ended(vpnk3) != 0, "vpnk3 handed client1 over"
    unslow(vpnk3, 1)
    restore(vpnk3)
    vpnk3.succeed("grep -q 'gone here' /tmp/move")
    vpnk3.fail("ip -6 route show table 210 | grep -q . || ip -4 route show table 210 | grep -q .")
    start = time.monotonic()
    vpnk1.wait_until_fails(holds(client1), timeout=120)
    print(f"vpnk1 dropped the copy it activated {time.monotonic() - start:.0f} s after the handover failed")
    connected(vpnk3, client1)
    assert holders(client1) == [vpnk3], f"client1 is at {[vpnk.name for vpnk in holders(client1)]}"
