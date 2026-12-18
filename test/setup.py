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
        if client in routed_clients:
            # Its SA comes up with the first packet into its XFRM interface.
            client.wait_until_succeeds(f"ping -c 1 -W 1 -I {vip4[client]} 10.0.3.1")
        else:
            client.succeed("swanctl --initiate --child vpn")
        connects(vpnk1, client)
    # A route-based client's VPNK deletes its CHILD SA after 10 s without traffic.
    for client in routed_clients:
        client.succeed(f"systemd-run --collect --unit keepalive ping -i 1 -I {vip[client]} 2001:db8:3::1")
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
