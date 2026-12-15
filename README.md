# Moving an IPsec client between VPN concentrators

A NixOS VM test: client1 (over IPv6) and client4 (over IPv4) move from vpnk1 to vpnk2, vpnk3 and back to vpnk1, keeping
their addresses, while pings and a TCP connection run through the tunnel. client2 and client3 sit behind one IPv4
NAT: client3 moves to vpnk3, client2 stays on vpnk1. New connections then spread over the VPNKs, and vpnk1 is drained.
Every link and every tunnel carries IPv4 and IPv6. No redirect: a moved client only has to connect again when the VPNK
deletes its SA.

```sh
nix build -L .#checks.x86_64-linux.move
```

```
client1 2001:db8:1::10, 10.0.1.10 ─────┐                ┌── vpnk1 ──┐
client4 2001:db8:1::40, 10.0.1.40 ─────┼── router ──────┼── vpnk2 ──┼── intern 2001:db8:3::1, 10.0.3.1
client2 10.0.5.20 ──┬── nat ───────────┘                └── vpnk3 ──┘
client3 10.0.5.30 ──┘   10.0.1.50
          service addresses 2001:db8:4::1 and 10.0.4.1 on every VPNK
          tunnel addresses 2001:db8:100::<n>0 and 10.100.0.<n>0 for client<n>
```

Unlike in the drawing, vpnk2 has a link to the router, as the others.

```
steer/   steer.c and services.steer, for the router
spis/    spis and services.spis, for each VPN concentrator
test/    the test: default.nix puts together the nodes (client, nat, router, vpnk, intern) and test.py
```

## Steering

The router routes the service addresses to vpnk1, and to vpnk*n* in table 10*n* for packets marked 10*n*
(`ip -4 rule` and `ip -6 rule fwmark 10n lookup 10n`). The marks come from `steer`, a tc program on the router's link
to the clients (`steer/steer.c`). It reads a packet's SPI (the initiator's IKE SPI or the ESP SPI, also in UDP behind a
NAT), over IPv4 or IPv6, and takes the first mark it finds in three maps:

1. `steer_sas`: an SPI and its mark, set by the VPNKs. `spis` (`spis/main.go`) runs on every VPNK, lists charon's SAs
   over vici after every change charon reports, and sends the router one line per SPI that came or went. On the router
   the socket unit `steer-sas` takes the lines on port 4711 and writes them into `steer_sas` with bpftool. So an SA
   reaches the VPNK that holds it, from whatever address the client sends, through rekeys too.
2. `steer_clients`: a client's address and its mark, set by the operator to move the client's next connection. An
   IPv4 address is held as IPv4-mapped IPv6 address, `::ffff:a.b.c.d`.
3. `steer_buckets`: 16 marks, set by the operator, one of which a hash of the sender's address (IPv4 mapped as above)
   picks. All of a client's packets, and those of the clients behind one NAT, land in the same bucket. A bucket of 0,
   as at the test's start, leaves the packet to the router's own route, to vpnk1.

The maps are pinned in /sys/fs/bpf under these names and outlive the program: a restart of `steer`, as a deploy does,
keeps them. After a crash of the router they are empty. `spis` then learns from a TCP keepalive (every 15 s, Go's
default) that its connection is gone, starts over and reports every SPI again.

Each VPNK takes its inbound ESP SPIs from its own range, 0x*n*0000000 to 0x*n*fffffff (`charon.spi_min`, `spi_max`), so
that no two VPNKs report the same one. strongSwan reads these as signed 32-bit numbers and falls back to its default
for larger ones, so a range above 0x7fffffff, like the default 0xc0000000 to 0xcfffffff, cannot be split this way.

A client's one CHILD SA carries both families. On each VPNK, strongSwan's updown writes the addresses of the clients
connected there into table 100, an IPv6 and an IPv4 one each, and BIRD announces them to intern over a BGP session
per family.

## The modules

```nix
# flake.nix
inputs.ipsec-multiserver-loadbalance-poc.url = "github:fsrv-xyz/ipsec-multiserver-loadbalance-poc";

# in each host's modules
imports = [ inputs.ipsec-multiserver-loadbalance-poc.nixosModules.default ];

# the router: the link the clients come in on, and a mark and routing table per concentrator
services.steer = { interface = "clients"; tables = [ 101 102 103 ]; };

# each concentrator: where steer takes the reports, and its own mark
services.spis = { router = "[2001:db8:2::1]:4711"; mark = 101; };
```

The routes of the service addresses in those tables, the filter that keeps clients off the concentrators' own
addresses, the SPI ranges and the client connections are the hosts' own configuration; `test/` shows each.

## Operating

Move client1 to vpnk3 (mark 103, 0x67), and back to the buckets; for client4, the key is `::ffff:10.0.1.40`, `00 00 00
00 00 00 00 00 00 00 ff ff 0a 00 01 28`:

```sh
router$ bpftool map update pinned /sys/fs/bpf/steer_clients \
          key hex 20 01 0d b8 00 01 00 00 00 00 00 00 00 00 00 10 value hex 67 00 00 00
vpnk1$  swanctl --terminate --ike client1 --force
router$ bpftool map delete pinned /sys/fs/bpf/steer_clients key hex 20 01 0d b8 00 01 00 00 00 00 00 00 00 00 00 10
vpnk3$  swanctl --terminate --ike client1 --force
```

The client gets the DELETE and connects to the service address again, which now leads to the other VPNK. That VPNK
gives it the same addresses. Behind a NAT, put the NAT's address into `steer_clients` only until the target has
reported the moved client's new SA (`bpftool map lookup` on `steer_sas` for its SPI): from then on that SA goes by its
SPIs.

Spread new connections over the three VPNKs, bucket *i* to mark 101 + *i* mod 3:

```sh
router$ for i in $(seq 0 15); do
          bpftool map update pinned /sys/fs/bpf/steer_buckets key $i 0 0 0 value $((101 + i % 3)) 0 0 0
        done
```

Drain vpnk1: give its buckets to another VPNK, point any `steer_clients` entry with its mark elsewhere, then terminate
its SAs one by one, each client connecting again where its bucket now points. Its existing SAs keep reaching it by
their SPIs until then.

Rotate the fleet by draining each VPNK into the one serviced just before it: every client then moves once per round.

## The test

After each move, `connected` checks both tunnel addresses at the client, both routes at intern and a ping over IPv4.
The pings that count losses go over IPv6.

| Subtest | |
|---|---|
| `bgp`, `connect` | intern peers with all VPNKs over both families; all clients connect to vpnk1 and reach intern over both |
| `tcp` | a TCP connection from client1 to intern |
| `vpnk1-vpnk2`, `vpnk2-vpnk3`, `vpnk3-vpnk1` | during the moves of client1 and client4, they and client2 ping every 10 ms. Afterwards each mover lost at most 50 and has one SA, with the same addresses, at the target; the source has none; intern routes its addresses to the target; client1's TCP connection carries on. client2 lost none and still has the same SA at vpnk1 |
| `roam` | client1 and client4, moved to vpnk3, change to addresses `steer_clients` does not hold, client1 over IPv6, client4 over IPv4. Afterwards they are still at vpnk3 through the service address, lost at most 50 pings each, and client1's TCP connection carries on |
| `rekey` | client1 and client4 rekey their IKE SA, then their CHILD SA, from those addresses. They stay at vpnk3, lose at most 50 pings each, and client1's TCP connection carries on |
| `nat` | client3 moves to vpnk3 behind the IPv4 NAT, by the NAT's address in `steer_clients` until vpnk3 has reported its SA, with ESP in UDP. client3 lost at most 50 pings; client2, from the same address, lost none and still has the same SA at vpnk1 |
| `nat-address` | the NAT changes its IPv4 address, which its clients do not notice. Afterwards vpnk1 and vpnk3 send to the new one; client2 and client3 lost at most 50 pings each |
| `spread` | the buckets are filled as above; every client connects again and lands where the hash of its sender address says: client1 at vpnk3, client4 at vpnk2, client2 and client3 together at vpnk1 |
| `drain` | vpnk1's buckets go to vpnk2, vpnk1 terminates its SAs one by one. Afterwards vpnk1 holds none, client2 and client3 are at vpnk2, each lost at most 50 pings; client1 and client4 lost none and have the same SAs |
| `rotate` | vpnk2 and vpnk3 are drained, each into the VPNK serviced before it, and every VPNK is switched off and on. Every client moves once, keeping its addresses; the others keep their SAs; client1's TCP connection carries on |
| `steer-restart` | `steer` restarts while all clients ping: each keeps its SA, at most 50 pings lost |
| `router-crash` | the router crashes and boots with empty maps: every client reaches intern again over both families through its old SA, client1 at vpnk2 |

Measured in pings at 10 ms (KVM, 2026-12-15, four runs):

| | client1, over IPv6 | client4, over IPv4 |
|---|---|---|
| vpnk1 to vpnk2 | 10 to 13 | 7 |
| vpnk2 to vpnk3 | 11 to 16 | 7 or 8 |
| vpnk3 to vpnk1 | 8 or 9 | 6 or 7 |
| address change | 10 or 11 | 0 |
| both rekeys | 3 or 4 | 2 or 3 |

Behind the IPv4 NAT, client3 lost 9 when it moved, client2 and client3 1 each when the NAT changed its address, and
6 or 7 each in the drain. client1 at vpnk2 lost 9 to 13 while `steer` restarted. Clients not moving lost none. After
the router's crash, every client was back 11 to 21 s after the crash, the router's boot included, once `spis` had
started over.

Each of these makes the test fail: no `spis` on vpnk3 (`roam`), `steer_clients` looked up before `steer_sas` (client2
in `nat`), no reading of ESP in UDP (client3 in `nat`), no `steer_buckets` (`spread`), no reading of IPv4 (client4
in the first move).

## What a move needs

- **One identity on every VPNK.** The client expects the one it was configured for. With certificates, every VPNK
  needs one for that name.
- **The client's addresses on every VPNK.** Here every VPNK has one connection and, per family, one pool of one
  address per client identity, the same everywhere. The client asks for its old addresses when it connects again,
  but a pool hands out its next free address, not the one asked for (`get_new` in strongSwan's `mem_pool.c`). With one
  pool per VPNK, every move changes the addresses and breaks the client's connections.
- **The service addresses as the sources of the VPNK's default routes.** charon takes its own address for a path only
  as the route's source or on its outgoing link (`get_route` in `kernel_netlink_net.c`). Otherwise MOBIKE moves the
  SA to the VPNK's outside address, which `steer` does not cover.
- **Clients reach the VPNKs at the service addresses only.** The VPNKs advertise their other addresses to the client
  (MOBIKE `ADD_6_ADDR`, `ADD_4_ADDR`, the inside ones too). After an address change the client would otherwise reach
  the VPNK at its outside address, past `steer`. The router drops what clients send to the VPNKs' link.
- **The steering before the SA goes.** Otherwise the client connects to the old VPNK again.

## Limits

- **Nothing secures the lines to the router.** Anyone who reaches port 4711 can steer any SA.
- **A crash of the router cuts the SAs on VPNKs other than vpnk1** until `spis` has reported them again, up to a
  keepalive interval after the boot. It also empties `steer_clients` and `steer_buckets`: new connections go to vpnk1
  until the operator fills them again.
- **New connections are steered by source address.** Clients behind one NAT always share a bucket. A client of the
  same address that connects while the NAT's address is in `steer_clients` goes to that target too.
- **The hash spreads addresses, not load.** With 16 buckets and few addresses, as in the test, the VPNKs get uneven
  shares.
- **Not tested:** ESP in UDP over IPv6, i.e. a client behind an IPv6 NAT. steer reads it with the code it reads IPv4
  with, after a fixed-size header.
- **After an address change, strongSwan's client sends new connections outside the tunnel.** charon's route in table
  220 no longer names the tunnel address as its source, so they leave from the new underlay address. Sockets bound to
  the tunnel address, like the TCP connection, are not affected.
