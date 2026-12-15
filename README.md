# Moving an IPsec client between VPN concentrators

A NixOS VM test: client1's IKEv2 tunnel moves from vpnk1 to vpnk2, vpnk3 and back to vpnk1, keeping its address, while
pings and a TCP connection run through it. client2 and client3 sit behind one NAT: client3 moves to vpnk3, client2 stays
on vpnk1. New connections then spread over the VPNKs, and vpnk1 is drained. No redirect: a moved client only has to
connect again when the VPNK deletes its SA.

```sh
nix build -L .#checks.x86_64-linux.move
```

```
client1 2001:db8:1::10 ───────────────────┐                ┌── vpnk1 ──┐
                                          ├── router ──────┼── vpnk2 ──┼── intern 2001:db8:3::1
client2 2001:db8:5::20 ──┬── nat ─────────┘                └── vpnk3 ──┘
client3 2001:db8:5::30 ──┘   2001:db8:1::50
          service address 2001:db8:4::1 on every VPNK
```

Unlike in the drawing, vpnk2 has a link to the router, as the others.

## Steering

The router routes the service address to vpnk1, and to vpnk*n* in table 10*n* for packets marked 10*n*
(`ip -6 rule fwmark 10n lookup 10n`). The marks come from `steer`, a tc program on the router's link to the clients
(`test/steer.c`). It reads a packet's SPI (the initiator's IKE SPI or the ESP SPI, also in UDP behind a NAT) and takes
the first mark it finds in three maps:

1. `sas`: an SPI and its mark, set by the VPNKs. `spis` (`spis/main.go`) runs on every VPNK, lists charon's SAs over
   vici after every change charon reports, and sends the router one line per SPI that came or went. On the router a
   socket unit takes the lines on port 4711 and writes them into `sas` with bpftool. So an SA reaches the VPNK that
   holds it, from whatever address the client sends, through rekeys too.
2. `clients`: a client's address and its mark, set by the operator to move the client's next connection.
3. `buckets`: 16 marks, set by the operator, one of which a hash of the sender's address picks. All of a client's
   packets, and those of the clients behind one NAT, land in the same bucket. A bucket of 0, as at the test's start,
   leaves the packet to the router's own route, to vpnk1.

On each VPNK, strongSwan's updown writes the addresses of the clients connected there into table 100, and BIRD
announces them to intern.

## Operating

Move client1 to vpnk3 (mark 103, 0x67), and back to the buckets:

```sh
router$ bpftool map update pinned /sys/fs/bpf/steer-maps/clients \
          key hex 20 01 0d b8 00 01 00 00 00 00 00 00 00 00 00 10 value hex 67 00 00 00
vpnk1$  swanctl --terminate --ike client1 --force
router$ bpftool map delete pinned /sys/fs/bpf/steer-maps/clients key hex 20 01 0d b8 00 01 00 00 00 00 00 00 00 00 00 10
vpnk3$  swanctl --terminate --ike client1 --force
```

The client gets the DELETE and connects to the service address again, which now leads to the other VPNK. That VPNK
gives it the same address. Behind a NAT, put the NAT's address into `clients` only until the target has reported the
moved client's new SA (`bpftool map lookup` on `sas` for its SPI): from then on that SA goes by its SPIs.

Spread new connections over the three VPNKs, bucket *i* to mark 101 + *i* mod 3:

```sh
router$ for i in $(seq 0 15); do
          bpftool map update pinned /sys/fs/bpf/steer-maps/buckets key $i 0 0 0 value $((101 + i % 3)) 0 0 0
        done
```

Drain vpnk1: give its buckets to another VPNK, point any `clients` entry with its mark elsewhere, then terminate its
SAs one by one, each client connecting again where its bucket now points. Its existing SAs keep reaching it by their
SPIs until then.

## The test

| Subtest | |
|---|---|
| `bgp`, `connect` | intern peers with all VPNKs; all clients connect to vpnk1 and reach intern from their addresses |
| `tcp` | a TCP connection from client1 to intern |
| `vpnk1-vpnk2`, `vpnk2-vpnk3`, `vpnk3-vpnk1` | during client1's move client1 and client2 ping every 10 ms. Afterwards client1 lost at most 50 and has one SA, with the same address, at the target; the source has none; intern routes its address to the target; its TCP connection carries on. client2 lost none and still has the same SA at vpnk1 |
| `roam` | client1, moved to vpnk3, changes to an address `clients` does not hold. Afterwards it is still at vpnk3 through the service address, lost at most 50 pings (sent from its tunnel address), and its TCP connection carries on |
| `rekey` | client1 rekeys its IKE SA, then its CHILD SA, from that address. It stays at vpnk3, loses at most 50 pings, and its TCP connection carries on |
| `nat` | client3 moves to vpnk3 behind the NAT, by the NAT's address in `clients` until vpnk3 has reported its SA, with ESP in UDP. client3 lost at most 50 pings; client2, from the same address, lost none and still has the same SA at vpnk1 |
| `nat-address` | the NAT changes its address, which its clients do not notice. Afterwards vpnk1 and vpnk3 send to the new one; client2 and client3 lost at most 50 pings each |
| `spread` | the buckets are filled as above; every client connects again and lands where the hash of its sender address says: client1 at vpnk3, client2 and client3 together at vpnk1 |
| `drain` | vpnk1's buckets go to vpnk2, vpnk1 terminates its SAs one by one. Afterwards vpnk1 holds none, client2 and client3 are at vpnk2, each lost at most 50 pings; client1 at vpnk3 lost none and has the same SA |

Measured in pings at 10 ms (KVM, 2026-12-15, nine runs of the moves, five of the rest):

| | lost |
|---|---|
| client1, vpnk1 to vpnk2 | 9 to 13 |
| client1, vpnk2 to vpnk3 | 9 to 14 |
| client1, vpnk3 to vpnk1 | 5 to 8 |
| client1, address change | 9 or 10 |
| client1, both rekeys | 3 or 4 |
| client3, move behind the NAT | 6 or 7 |
| client2 and client3, the NAT changes its address | 1 each |
| client2 and client3, drain | 5 to 7 each |

client2 lost none while others moved, client1 none during the drain. Each of these makes the test fail: no `spis` on
vpnk3 (`roam`), `clients` looked up before `sas` (client2 in `nat`), no reading of ESP in UDP (client3 in `nat`), no
`buckets` (`spread`).

## What a move needs

- **One identity on every VPNK.** The client expects the one it was configured for. With certificates, every VPNK
  needs one for that name.
- **The client's address on every VPNK.** Here every VPNK has one connection and one pool of one address per client
  identity, the same everywhere. The client asks for its old address when it connects again, but a pool hands out its
  next free address, not the one asked for (`get_new` in strongSwan's `mem_pool.c`). With one pool per VPNK, every
  move changes the address and breaks the client's connections.
- **The service address as the source of the VPNK's default route.** charon takes its own address for a path only as
  the route's source or on its outgoing link (`get_route` in `kernel_netlink_net.c`). Otherwise MOBIKE moves the SA to
  the VPNK's outside address, which `steer` does not cover.
- **Clients reach the VPNKs at the service address only.** The VPNKs advertise their other addresses to the client
  (MOBIKE `ADD_6_ADDR`, the inside one too). After an address change the client would otherwise reach the VPNK at its
  outside address, past `steer`. The router drops what clients send to the VPNKs' link.
- **The steering before the SA goes.** Otherwise the client connects to the old VPNK again.

## Limits

- **Nothing secures the lines to the router.** Anyone who reaches port 4711 can steer any SA.
- **Restarts are not tested.** By the code, a restarted `spis` sends every SPI it holds but deletes none that went away
  meanwhile, and a restarted router gets the SPIs only once they next change, as `spis` notices the closed connection
  only when it writes.
- **Each VPNK picks its inbound ESP SPIs on its own**, from 0xc0000000 to 0xcfffffff. Should two pick the same one, the
  later `update` wins and a `delete` takes the other's entry. Disjoint `charon.spi_min` and `charon.spi_max` per VPNK
  would rule that out; not done here.
- **New connections are steered by source address.** Clients behind one NAT always share a bucket. A client of the
  same address that connects while the NAT's address is in `clients` goes to that target too.
- **The hash spreads addresses, not load.** With 16 buckets and few addresses, as in the test, the VPNKs get uneven
  shares; vpnk2 gets no client in `spread`.
- **After an address change, strongSwan's client sends new connections outside the tunnel.** charon's route in table
  220 no longer names the tunnel address as its source, so they leave from the new underlay address. Sockets bound to
  the tunnel address, like the TCP connection, are not affected.
