# Moving an IPsec client between VPN concentrators

A NixOS VM test: a client's IKEv2 tunnel moves from vpnk1 to vpnk3 and back, keeping its address, while pings and a
TCP connection run through it. No redirect: the client only has to connect again when the VPNK deletes its SA.

```sh
nix build -L .#checks.x86_64-linux.move
```

```
client ── router ──── vpnk1 ──┬── intern
2001:db8:1::10    └── vpnk3 ──┘   2001:db8:3::1
          service address 2001:db8:4::1 on both VPNKs, announced to the router by the active one
```

The move:

```sh
vpnk3$ birdc enable service                         # announce the service address
vpnk1$ birdc disable service                        # withdraw it; once the router routes it to vpnk3:
vpnk1$ swanctl --terminate --ike client --force
```

The client gets the DELETE and connects to the service address again, now at vpnk3, which gives it the same address.
On each VPNK, vici-watch writes the client's address into table 100 while it is connected there, and BIRD announces
it to intern. vpnk2 of the drawing has no link to the router and is left out.

| Subtest | |
|---|---|
| `bgp`, `connect` | router and intern peer with both VPNKs; the client connects to vpnk1 and reaches intern from its address |
| `tcp` | a TCP connection from the client to intern |
| `vpnk1-vpnk3`, `vpnk3-vpnk1` | during the move, a ping every 10 ms, at most 50 lost. Afterwards the client has one SA, with the same address, and the target holds it; the source has none; intern routes the address to the target; the TCP connection carries on |

Measured over seven runs (KVM, 2026-12-15): per move, 11 to 16 pings lost towards vpnk3, 8 to 10 back, so 80 to
160 ms from the service address's withdrawal until intern routes to the target.

## What a move needs

- **One identity on every VPNK.** The client expects the one it was configured for. With certificates, every VPNK
  needs one for that name.
- **The client's address on every VPNK.** Here that is one pool of one address per client identity, the same
  everywhere. The client asks for its old address when it connects again, but a pool hands out its next free address,
  not the one asked for (`get_new` in strongSwan's `mem_pool.c`). With one pool per VPNK, every move changes the
  address and breaks the client's connections.
- **The service address as the source of the VPNK's default route.** charon takes its own address for a path only as
  the route's source or on its outgoing link (`get_route` in `kernel_netlink_net.c`). Otherwise MOBIKE moves the SA to
  the VPNK's outside address, which the move does not touch.
- **The router at the target before the SA goes.** Otherwise the client connects to the old VPNK again.
