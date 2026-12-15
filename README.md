# Moving an IPsec client between VPN concentrators

A NixOS VM test: client1's IKEv2 tunnel moves from vpnk1 to vpnk3 and back, keeping its address, while pings and a
TCP connection run through it. client2 stays on vpnk1 the whole time. No redirect: a moved client only has to connect
again when the VPNK deletes its SA.

```sh
nix build -L .#checks.x86_64-linux.move
```

```
client1 2001:db8:1::10 ──┐                ┌── vpnk1 ──┐
                         ├── router ──────┤           ├── intern 2001:db8:3::1
client2 2001:db8:1::20 ──┘                └── vpnk3 ──┘
          service address 2001:db8:4::1 on both VPNKs
```

The router routes the service address to vpnk1, and to vpnk3 in table 103. A rule per client decides which one its
packets reach. The move to vpnk3:

```sh
router$ ip -6 rule add from 2001:db8:1::10 to 2001:db8:4::1 lookup 103
vpnk1$  swanctl --terminate --ike client1 --force
```

and back:

```sh
router$ ip -6 rule del from 2001:db8:1::10 to 2001:db8:4::1
vpnk3$  swanctl --terminate --ike client1 --force
```

The client gets the DELETE and connects to the service address again, which now leads to the other VPNK. That VPNK
gives it the same address. On each VPNK, vici-watch writes the addresses of the clients connected there into table
100, and BIRD announces them to intern. vpnk2 of the drawing has no link to the router and is left out.

| Subtest | |
|---|---|
| `bgp`, `connect` | intern peers with both VPNKs; both clients connect to vpnk1 and reach intern from their addresses |
| `tcp` | a TCP connection from client1 to intern |
| `vpnk1-vpnk3`, `vpnk3-vpnk1` | during client1's move both clients ping every 10 ms. Afterwards client1 lost at most 50 and has one SA, with the same address, at the target; the source has none; intern routes its address to the target; its TCP connection carries on. client2 lost none and still has the same SA at vpnk1 |
| `roam` | client1, moved to vpnk3 by the rule, changes its address. Afterwards it is still at vpnk3, now at vpnk3's outside address, lost at most 50 pings (sent from its tunnel address), and its TCP connection carries on |

Measured over seven runs (KVM, 2026-12-15): client1 lost 14 or 15 pings towards vpnk3 and 5 to 7 back, so 50 to
150 ms from the router rule until intern routes to the target. client2 lost none. In five runs with `roam`, client1 lost
10 or 11 pings when it changed its address.

## What a move needs

- **One identity on every VPNK.** The client expects the one it was configured for. With certificates, every VPNK
  needs one for that name.
- **The client's address on every VPNK.** Here every VPNK has one connection and one pool of one address per client
  identity, the same everywhere. The client asks for its old address when it connects again, but a pool hands out its
  next free address, not the one asked for (`get_new` in strongSwan's `mem_pool.c`). With one pool per VPNK, every
  move changes the address and breaks the client's connections.
- **The service address as the source of the VPNK's default route.** charon takes its own address for a path only as
  the route's source or on its outgoing link (`get_route` in `kernel_netlink_net.c`). Otherwise MOBIKE moves the SA to
  the VPNK's outside address, which the router rule does not cover.
- **The router rule before the SA goes.** Otherwise the client connects to the old VPNK again.

## Limits

- **Clients are told apart by their source address.** Clients behind one NAT address share it, so a rule moves them
  together.
- **A moved client that changes its address leaves the router's control.** The rule no longer matches its new
  address, and its packets to the service address reach the default VPNK, which does not know its SA. It keeps the SA
  only because MOBIKE also tries the addresses the VPNK advertised (`ADD_6_ADDR`, the inside one too). It reaches the
  VPNK at its outside address and stays there, past the rule and the service address.
- **After the change, strongSwan's client sends new connections outside the tunnel.** charon's route in table 220 no
  longer names the tunnel address as its source, so they leave from the new underlay address. Sockets bound to the
  tunnel address, like the TCP connection, are not affected.
