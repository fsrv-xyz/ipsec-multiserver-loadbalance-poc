# Moving an IPsec client between VPN concentrators

A NixOS VM test: client1 (over IPv6) and client4 (over IPv4) move from vpnk1 to vpnk2, vpnk3 and back to vpnk1, while
pings and a TCP connection run through the tunnel. Each VPNK hands their SAs over to the next, keys, message IDs and
sequence numbers included: the clients keep their SAs and lose no packet. client2 and client3 sit behind one IPv4
NAT: client3 moves to vpnk3, client2 stays on vpnk1. New connections then spread over the VPNKs, and vpnk1 is drained.
Every link and every tunnel carries IPv4 and IPv6. `move-prod` and `faults-prod` run the same with production's
settings, `route` with production's route-based clients and timers, `scale` hands 200 SAs over at once.

```sh
nix build -L .#checks.x86_64-linux.move
nix build -L .#checks.x86_64-linux.faults
nix build -L .#checks.x86_64-linux.move-prod
nix build -L .#checks.x86_64-linux.faults-prod
nix build -L .#checks.x86_64-linux.route
nix build -L .#checks.x86_64-linux.scale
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
steer/     steer.c and services.steer, for the router
spis/      spis and services.spis, for each VPN concentrator
handover/  handover and services.handover, for each VPN concentrator, with a patch to strongSwan's ha plugin
test/      the tests: default.nix puts together the nodes (client, routed, libreswan, nat, router, vpnk, intern), lib.py
           and setup.py come first in all, then move, faults, route and scale, each a .nix and a .py
```

## Steering

The router routes the service addresses to vpnk1, and to vpnk*n* in table 10*n* for packets marked 10*n*
(`ip -4 rule` and `ip -6 rule fwmark 10n lookup 10n`). The marks come from `steer`, a tc program on the router's link
to the clients (`steer/steer.c`). It reads a packet's SPIs (the IKE SPIs or the ESP SPI, also in UDP behind a NAT), over
IPv4 or IPv6, and takes the first mark it finds in four maps:

1. `steer_sas`: an SPI and its mark, set by the VPNKs. `spis` (`spis/main.go`) runs on every VPNK, lists charon's SAs
   over vici after every change charon reports, and sends the router one line per SPI that came or went. On the router
   the socket unit `steer-sas` takes the lines on port 4711 and writes them into `steer_sas` with bpftool. So an SA
   reaches the VPNK that holds it, from whatever address the client sends, through rekeys too. The router deletes an
   SPI only while it still leads to the VPNK that reports it gone: after a handover, the target has reported it. The
   key is the initiator's IKE SPI or the ESP SPI.
2. `steer_vpnks`: a label and its mark, from `services.steer.labels`, for SPIs no VPNK has reported yet, as right
   after a rekey, or in an IKE SA the VPNK initiated itself to authenticate the client anew. The label is the top four
   bits of the SPI the VPNK chose: of the responder's IKE SPI when the client sends as initiator, else of the
   initiator's, and of the ESP SPI. Each VPNK labels its IKE SPIs with its number (`charon.spi_mask`, `spi_label`), its
   ESP SPIs by its range (below). An IKE_SA_INIT request carries no SPI of the VPNK's yet and goes on to the next map.
3. `steer_clients`: a client's address and its mark, set by the operator to move the client's next connection. An
   IPv4 address is held as IPv4-mapped IPv6 address, `::ffff:a.b.c.d`.
4. `steer_buckets`: 16 marks, set by the operator, one of which a hash of the sender's address (IPv4 mapped as above)
   picks. All of a client's packets, and those of the clients behind one NAT, land in the same bucket. A bucket of 0,
   as at the test's start, leaves the packet to the router's own route, to vpnk1.

The maps are pinned in /sys/fs/bpf under these names and outlive the program: a restart of `steer`, as a deploy does,
keeps them. After a crash of the router they are empty. `spis` then learns from a TCP keepalive (every 15 s, Go's
default) that its connection is gone, starts over and reports every SPI again.

Each VPNK takes its inbound ESP SPIs from its own range, 0x*n*0000000 to 0x*n*fffffff (`charon.spi_min`, `spi_max`), so
that no two VPNKs report the same one, but for handed-over SAs, which keep their SPIs. strongSwan reads these as signed
32-bit numbers and falls back to its default for larger ones, so a range above 0x7fffffff, like the default 0xc0000000
to 0xcfffffff, cannot be split this way.

A client's one CHILD SA carries both families. On each VPNK, strongSwan's updown writes the addresses of the clients
connected there into table 100, an IPv6 and an IPv4 one each, and BIRD announces them to intern over a BGP session
per family. It counts the CHILD SAs up per address and deletes the route with the last: in a reauthentication the new
CHILD SA comes up before the old one goes down, and a client may have more than one.

## Handover

```sh
vpnk1$ handover move client1 '[2001:db8:3::12]:4712'
```

moves client1's IKE SA, with its CHILD SAs, from vpnk1 to vpnk2. The client keeps its SAs and notices nothing.

- **The record.** charon's `ha` plugin sends a message for every change of an SA: the key exchange's secret and the
  nonces, from which the keys follow, identities, addresses, virtual IPs, message IDs, each CHILD SA. `handover`
  (`handover/main.go`) takes them on 127.0.0.2 and keeps them per IKE SA, with those of the IKE SAs it rekeyed, as its
  CHILD SAs may stem from their keys, and of the client's moves the last only. They stay on the VPNK until a move, and
  go to its target only. `handover` keeps them in `/run/handover` as well, with the SAs it took, and reads them again
  when it restarts; the plugin sends each message once, into a socket systemd holds (`handover.socket`), where what
  charon sends meanwhile waits.
- **The move.** The source waits while a CHILD SA is being set up or rekeyed, up to 10 s; one replaced in a rekey,
  kept 5 s for what is still under way, stays behind. It makes the IKE SA passive: charon no longer answers or sends
  for it, while its CHILD SAs keep carrying packets. It sends the record and the CHILD SAs' ESP sequence numbers to
  the target's `handover` over TCP. The target's charon recreates the SAs from the record, passive, and once it has
  the client where the source has it, `handover` sets their sequence numbers (`XFRM_MSG_NEWAE`). Once the target is
  ready, the source sends what reaches it for the client on to the target, unencrypted over the inside link: outbound
  policies of its own let the client's addresses pass ahead of charon's, and routes in table 210, which a rule looks
  up before charon's table 220, lead them to the target. The client's addresses are its virtual IPs, or for a
  route-based SA the networks routed into the XFRM interfaces its CHILD SAs carry (their `if-id-out`): forwarded
  packets match no policy with an if_id, so there the source's policies only count what takes the detour. charon's policies stay, as a packet that found one deleted
  under it would be lost; the source's own carry a mark, as the kernel replaces a policy of the same selector and mark
  whatever the priority. Then it commits, and only then does the target activate the SAs: updown writes the client's
  routes, BIRD announces them, `spis` reports the SPIs and the router sends the client's packets to the target.
  Without the commit, the target deletes its copy, and the source drops the detour and takes its own back, without
  reporting it up again and counting on past what the target may have sent through the detour. Without an answer to
  the commit within 10 s, the source asks the target on a new connection whether it activated the SA, which the target
  remembers for as long as the source may ask, as it may have handed the SA on or rekeyed it since. If not, it never
  will: it keeps its copy 2 s longer, for what the detour still sends it, and the source takes its own back. The
  target waits for the commit longer than the source for the answer, so that the source asks first. After the
  handover, the source takes its routes down, waits for intern to follow, deletes its passive copy, which sends the
  client nothing, and the detour. Should charon have deleted the passive copy meanwhile, as when the client connected
  anew with INITIAL_CONTACT, the source drops the detour at once, which would take the new SA's traffic away.
- **Sequence numbers.** The plugin installs a CHILD SA with no packet counted: the client would drop what the target
  sends as replayed. The target counts on from 2^20 above the source, past whatever the source still encrypts. A
  packet of the source that reached the client after one of the target would fall below the client's replay window;
  with the detour, everything the source encrypted left before anything that the target encrypts reached the source.
- **The patch** (`handover/strongswan.patch`) adds commands for one IKE SA, by its unique ID, to the plugin's control
  FIFO, `/var/run/charon.ha`: `p` makes it passive, `a` makes it active, its CHILD SAs moved to its current addresses,
  reported up to updown and vici and timed for inactivity, which the plugin's CHILD SAs otherwise never are, `w`
  reports them down, `r` makes it active again where `p` made it passive. The
  FIFO's own commands take or drop whole segments, all SAs whose peer address hashes alike, and destroy the half-open
  ones among them. The patch also sends address changes (MOBIKE, NAT), which the plugin keeps to the node they happen
  on, and moves a passive IKE SA's CHILD SAs along, which the plugin leaves where it installed them: the target would
  send what reaches it through the detour to where the client was. Heartbeat and segments stay off: no ClusterIP.
  charon reads one command per opening of the FIFO and drops one written while it acts on another: `handover` repeats
  each until it sees it take effect. Last, the plugin hands over the message IDs but not the answer to the client's
  last request: should that answer be lost, the target would ignore the client's repetition until the client gave up.
  The patch has charon process such a repetition again (`task_manager_v2.c`), as it does every request that leaves no
  rekeyed SA behind, which handover waits for.

## The modules

```nix
# flake.nix
inputs.ipsec-multiserver-loadbalance-poc.url = "github:fsrv-xyz/ipsec-multiserver-loadbalance-poc";

# in each host's modules
imports = [ inputs.ipsec-multiserver-loadbalance-poc.nixosModules.default ];

# the router: the link the clients come in on, a mark and routing table per concentrator, and its mark per SPI label
services.steer = {
  interface = "clients";
  tables = [ 101 102 103 ];
  labels = { "1" = 101; "2" = 102; "3" = 103; };
};

# each concentrator: where steer takes the reports, and its own mark
services.spis = { router = "[2001:db8:2::1]:4711"; mark = 101; };

# each concentrator: where it takes SAs from the others; brings the patched strongSwan with its ha plugin
services.handover = { enable = true; listen = "[2001:db8:3::11]:4712"; };
```

The routes of the service addresses in those tables, the filter that keeps clients off the concentrators' own
addresses, the one that keeps `handover`'s port to the other concentrators, the SPI ranges and the client connections
and labels are the hosts' own configuration; `test/` shows each. Clients reach the inside addresses through their tunnels too.

## Operating

Move client1 to vpnk3, its SAs by handover, its next connections by `steer_clients` (mark 103, 0x67); for client4,
the key is `::ffff:10.0.1.40`, `00 00 00 00 00 00 00 00 00 00 ff ff 0a 00 01 28`:

```sh
router$ bpftool map update pinned /sys/fs/bpf/steer_clients \
          key hex 20 01 0d b8 00 01 00 00 00 00 00 00 00 00 00 10 value hex 67 00 00 00
vpnk1$  handover move client1 '[2001:db8:3::13]:4712'
```

`handover move` returns once the target holds the SAs and the source has let go of them. Behind a NAT, the handover
alone moves one client: the NAT's address in `steer_clients` would take the next connections of all clients behind it
along.

Spread new connections over the three VPNKs, bucket *i* to mark 101 + *i* mod 3:

```sh
router$ for i in $(seq 0 15); do
          bpftool map update pinned /sys/fs/bpf/steer_buckets key $i 0 0 0 value $((101 + i % 3)) 0 0 0
        done
```

Drain vpnk1: give its buckets to another VPNK, point any `steer_clients` entry with its mark elsewhere, then hand its
SAs over one by one. Its existing SAs keep reaching it by their SPIs until then.

Rotate the fleet by draining each VPNK into the one serviced just before it: every client then moves once per round.

## The tests

Six checks, each on VMs of its own: `move`, `faults`, the same two with production's settings, `route` and `scale`.
After each move, `connected` checks both tunnel addresses at the client, both routes at intern and a ping over IPv4.
The pings that count losses go over IPv6. VPNKs and clients run DPD every 2 s, so that exchanges of both are under way
while SAs are handed over. After every handover, the source holds no ESP SA, policy or table 100 route of the client.

`move-prod` and `faults-prod` run every subtest of `move` and `faults` as production does: ESP in UDP for every client
(`encap = yes`, on the VPNKs too), IKE `aes256-sha256-prfsha256-ecp256-ecp384` and ESP `aes256-sha256-ecp256-ecp384`
(a key exchange in every CHILD SA rekey, which `rekey` asserts before `vpnk-rekey` hands such SAs over), `unique =
replace` on the VPNKs; libreswan with `encapsulation=yes` and the same algorithms.

`move`:

| Subtest | |
|---|---|
| `bgp`, `connect` | intern peers with all VPNKs over both families; all clients connect to vpnk1 and reach intern over both, but not `handover` on vpnk1 |
| `tcp` | a TCP connection from client1 to intern |
| `vpnk1-vpnk2`, `vpnk2-vpnk3`, `vpnk3-vpnk1` | client1 and client4 are handed over, their next connections steered to the target by `steer_clients`, while they and client2 ping every 10 ms. None of them lost a ping or changed its IKE or ESP SPIs. The source holds no SA of the movers, intern routes their addresses to the target, the router steers their SPIs there; client1's TCP connection carries on. client2 stays at vpnk1 |
| `refused` | vpnk1 hands client1 over to a port nobody listens on: the move fails, client1 stays at vpnk1, active, with the same SAs and no ping lost |
| `concurrent` | vpnk1 hands client1 and client4 over at once; then, over inside links slowed to 300 ms, vpnk2 hands client1 to vpnk1 while vpnk1 hands client4 to vpnk2. Each ends up active at exactly one VPNK; no client lost a ping or changed its SAs |
| `load` | 5 Mbit/s of UDP into client1 and out of client4 while both go round the VPNKs: no datagram lost, no packet dropped as replayed or without SA or policy on the clients or VPNKs |
| `reorder` | what intern sends vpnk1 arrives 10 ms late, while client1 gets 10 Mbit/s of UDP and moves to vpnk2: no datagram lost, none dropped as replayed. Without the detour, about 10 are (20 of 16690 at 20 Mbit/s) |
| `slow-bgp` | vpnk1's BGP messages take 3 s to intern while vpnk1 hands client1 over to vpnk2: vpnk1 keeps the detour until no packet for client1 takes it, no ping lost. With a fixed 2 s, 92 of 1500 are |
| `roam` | client1 and client4, handed over to vpnk3, change to addresses `steer_clients` does not hold, client1 over IPv6, client4 over IPv4. They stay at vpnk3 through the service address, losing at most 50 pings each. vpnk3 then hands them over to vpnk2 at the new addresses, its commits taking 300 ms, no ping lost, SAs unchanged |
| `rekey` | client1 and client4 rekey their IKE SA at vpnk2, which then hands them over to vpnk3, where they rekey their CHILD SA. Each rekey loses at most 50 pings, the handover none; client1's TCP connection carries on |
| `vpnk-rekey` | vpnk3 rekeys client1's and client4's CHILD SAs and hands them over to vpnk2 at once, the replaced ones staying behind; vpnk2 rekeys their IKE and CHILD SAs and hands them over to vpnk3. Each rekey loses at most 50 pings, the handovers none |
| `lost-answer` | client1 rekeys its CHILD SA at vpnk3, which loses its answer to client1's DELETE of the CHILD SA replaced, and hands client1 over to vpnk2 at once. vpnk2 answers the repeated DELETE: client1's next rekey completes within 30 s |
| `forged` | while the router holds client1's own IKE messages back, vpnk3 takes client1 over and gets IKE headers with its SPIs and message IDs from 300 down to 0, garbage behind: it takes them for nothing, and client1's next rekey completes |
| `nat` | vpnk1 hands client3 over to vpnk3, behind the IPv4 NAT, with ESP in UDP. client3 and client2, from the same address, lost no ping and keep their SAs; client2 stays at vpnk1 |
| `nat-address` | the NAT changes its IPv4 address, which its clients do not notice. Afterwards vpnk1 and vpnk3 send to the new one; client2 and client3 lost at most 50 pings each. vpnk3 then hands client3 over to vpnk1, which sends to the new address too, no ping lost |
| `spread` | the buckets are filled as above; every client connects again and lands where the hash of its sender address says: client1 at vpnk3, client4 at vpnk2, client2 and client3 together at vpnk1. The router forgets the SPIs of the SAs they left |
| `drain` | vpnk1's buckets go to vpnk2, vpnk1 hands its SAs over one by one. Afterwards vpnk1 holds none, client2 and client3 are at vpnk2; no client lost a ping or changed its SAs |
| `rotate` | vpnk2 and vpnk3 are drained, each into the VPNK serviced before it once that has its BGP sessions back, and every VPNK is switched off and on. Every client moves once, loses no ping and keeps its SAs; client1's TCP connection carries on |
| `steer-restart` | `steer` restarts while all clients ping: each keeps its SA, at most 100 pings lost |
| `router-crash` | the router crashes and boots with empty maps: every client reaches intern again over both families through its old SA, client1 at vpnk2 |

`faults`, with client2 authenticating by certificate, client3 behind the NAT over IPv6 by EAP-MSCHAPv2, and client5
running libreswan:

| Subtest | |
|---|---|
| `tcp-load` | TCP as fast as it goes, down to client1 and up from client4, through six handovers: both connections last, no packet dropped for want of an SA or policy, at most 100 as replayed |
| `many` | vpnk1 hands all four strongSwan clients over at once, to vpnk2 and vpnk3, and they hand them back at once: no ping lost, SAs unchanged |
| `libreswan` | client5, running libreswan, goes from vpnk1 to vpnk2, vpnk3 and back: no ping lost, SAs unchanged. vpnk1 then rekeys its CHILD and IKE SA with it |
| `target-down` | vpnk3's charon is stopped: the handover fails, client1 stays at vpnk1, active, no ping lost |
| `no-ready` | vpnk2 takes the transfer, but its answers never leave: vpnk1 gives up after 30 s and keeps client1, vpnk2 deletes its copy, no ping lost |
| `lost-commit-answer` | vpnk2's answer to the commit is lost: vpnk1 asks vpnk2, which has client1 active, and finishes the handover, no ping lost |
| `handed-on-before-asked` | vpnk2's answer to vpnk1's commit is lost, and vpnk2 hands client1 on to vpnk3 before vpnk1 asks: vpnk2 answers that it took client1, vpnk1 finishes, client1 is active at vpnk3 alone, no ping lost |
| `target-restart` | vpnk3's answer to vpnk2's commit is lost, and its `handover` is killed once it activated client1: started again, it answers vpnk2's question from what it kept, and vpnk2 finishes, no ping lost |
| `lost-commit` | the commit never reaches vpnk3: vpnk3 deletes its copy after 30 s, vpnk2, asking, learns so and keeps client1, active, no ping lost |
| `two-children` | client1 has a second CHILD SA, for intern's IPv6 address alone: both are handed over, no ping lost through either; the first carries on once the second goes |
| `esn` | with a CHILD SA of extended sequence numbers, vpnk3 refuses to hand client1 over, and client1 stays, active, no ping lost |
| `roam-back` | client1 changes its address and back before vpnk1 hands it over, the commit taking 300 ms: no ping lost |
| `auth` | client2 and client3 are handed over to vpnk3 and authenticate anew there, steered by `steer_clients`; client3's ESP in UDP over IPv6 follows its SPIs. Then vpnk3 hands them on |
| `reauth` | client1 authenticates anew at vpnk2, which keeps its routes and hands the new SAs on |
| `reauth-elsewhere` | client1, at vpnk3, authenticates anew while `steer_clients` sends it to vpnk2: its new SAs come up at vpnk2, vpnk3 keeps nothing of it, at most 2 s of pings lost |
| `handover-restart` | `handover` on vpnk2 stands still while client1 rekeys its CHILD SA, then restarts: it hands client1 over from what it kept and what the socket held meanwhile |
| `soak` | client1 goes between vpnk1 and vpnk2 twelve times while it rekeys its CHILD SA every 3 s and its IKE SA every 12 s: one IKE SA at one VPNK afterwards, none passive anywhere, at most 10 pings lost |
| `collision` | client1 and vpnk2 rekey client1's CHILD SA at once, their requests crossing, and vpnk2 hands client1 over right after: one CHILD SA at vpnk3, at most 50 pings lost |
| `source-crash` | vpnk3 crashes after it handed client4 over, before it deleted its copy: client4 keeps its SAs at vpnk1, no ping lost |

`route`, with production's clients and settings: client1 over IPv6 and client4 over IPv4 behind the NAT, each
route-based, with a network of its own (`2001:db8:200:<n>0::/64`, `10.200.<n>0.0/24`) behind an XFRM interface, its
SA's selectors covering everything, its CHILD SA set up by the first packet into the interface. Each VPNK has an XFRM
interface per client, if_id 10*n* + *k*, and routes the client's networks into it; updown announces them. The VPNKs
rekey CHILD SAs after 30 s, authenticate anew after 2 min, 30 s of it margin, and delete a CHILD SA after 10 s without
traffic (production: 1 h, 4 h, 60 min); the clients keep a ping running. DPD gives up after 47 s (`retransmit_tries = 3`).

| Subtest | |
|---|---|
| `no-default` | intern learns the clients' networks, no default route |
| `vpnk1-vpnk2`, `vpnk2-vpnk3`, `vpnk3-vpnk1` | after a rekey of the source's own, both clients go to the next VPNK, both at one VPNK before and after, their policies told apart by if_id alone: no ping lost, SAs unchanged, client1's TCP connection carries on |
| `expiry` | stays of 40 s at each VPNK: each rekeys the CHILD SAs it took, at most 50 pings lost, one IKE SA at that VPNK |
| `vpnk-reauth` | both stay 2.5 min at vpnk2 while `steer_clients` sends them to vpnk1: vpnk2 authenticates them anew, initiating, its packets reaching it by the label of its SPIs; at most 50 pings lost |
| `inactivity` | client4 goes quiet after a handover to vpnk3: vpnk3 deletes the CHILD SA it took after 10 s, before its first rekey; the next packet sets one up |
| `break-before-make` | client4 authenticates anew deleting its IKE SA first, as production's client package on strongSwan before 6.0; the pings in between are lost |
| `reconnect-elsewhere` | client1 starts over without a DELETE and connects to vpnk3: vpnk1 keeps the old SA until DPD gives up |
| `reconnect-at-source` | client1 starts over without a DELETE while vpnk3 hands it over to vpnk1, and connects to vpnk3 again: vpnk3 deletes the passive copy, the handover fails, vpnk3 drops its detour and keeps the new SA; vpnk1 activated the copy and keeps it until DPD gives up |

Measured in two local runs (2026-12-18): no ping lost in the six handovers of the first three, at most 12 of 15000 in
`vpnk-reauth`, 6 to 9 in `break-before-make`; the CHILD SA went 10 or 11 s after the handover; DPD gave up after 48 to
50 s.

`scale`: loader stands for 200 clients, a connection each (`load1` to `load200`) with an address from a pool of its
own, as production's VPNKs have a connection per profile. All connect to vpnk1, then vpnk1 hands them over to vpnk2 at
once, 200 requests on `handover`'s control socket: afterwards all are at vpnk2, none at vpnk1, none passive anywhere,
and the router steers every SPI to vpnk2. In a local run (2026-12-18) that took 194 s, see the limits.

Measured in pings at 10 ms (KVM, 2026-12-16, three runs):

| | client1, over IPv6 | client4, over IPv4 |
|---|---|---|
| each handover | 0 | 0 |
| address change | 2 to 4 | 9 or 10 |
| IKE rekey | 0 | 0 |
| CHILD rekey | 1 to 4 | 2 or 3 |

Behind the IPv4 NAT, client2 and client3 lost none in the handovers and 1 each when the NAT changed its address.
With UDP at 20 and at 100 Mbit/s each way, into client1 and out of client4, none of 229178 datagrams was lost in six
handovers, as many as without (one run).

Ad hoc, outside the test (2026-12-16, one run each):

- **50 handovers** of client1 between vpnk1 and vpnk2 while it rekeyed its CHILD SA every 3 s: each took 2.1 s,
  client1 kept its IKE SA, vpnk2 and vpnk3 held nothing afterwards. 60 of 10580 pings were lost, all within 40 ms after
  a rekey while client1 was at vpnk2; 20 rekeys at vpnk1 without handovers lost none. steer now sends such new SPIs
  by their label.
- **`concurrent` lost one ping** of client4 out of 3000 once in nine runs, with no IKE or xfrm error logged; not
  followed up. In CI on 2026-12-18 it lost one in `move` (client4) and in `move-prod` (client2, which does not move)
  and none when both jobs ran again.
- **TCP filling the link**, about 400 Mbit/s down to client1 and 550 up from client4, through six handovers: no
  packet dropped by IPsec, but the retransmits rose from 1607 to 2699 down and from 1406 to 1928 up (1780 to 2484 and
  1353 to 1788 in a second run), the handovers reordering what the source and the target forward. The connections
  carried on.
client1 at vpnk2 lost 10 to 13 while `steer` restarted. After the router's crash, every client was back 11 to 21 s
after the crash, the router's boot included, once `spis` had started over (2026-12-15).

Each of these makes the test fail: no sequence numbers set at the target (client4 in `vpnk1-vpnk2`), a router that
deletes an SPI whatever mark it holds (`vpnk1-vpnk2`), no record of the IKE SAs a rekeyed one came from (`rekey`),
`steer_clients` looked up before `steer_sas` (client1 in `vpnk1-vpnk2`), no reading of IPv4 (client4 in
`vpnk1-vpnk2`), no `spis` on vpnk3 (`vpnk2-vpnk3`), no reading of ESP in UDP (client3 in `nat`), no `steer_buckets`
(`spread`), a passive IKE SA's CHILD SAs left where they were installed (client1 in `roam`, 27 of 600 pings lost). In
`faults`: no question after an unanswered commit (`lost-commit-answer`), a failed handover taking the SA back with
`a`, which reports it up once more (`lost-commit-answer`, the route stays at vpnk1), the detour's policies without a
mark of their own (`lost-commit`), no sequence numbers raised as the source takes the SA back (`lost-commit`), the
target dropping its copy before the source asked (`lost-commit`, 1369 of 6000 pings lost), an updown deleting the
route at every CHILD SA down (`reauth`, 1401 of 1500 pings lost).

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
- **Routers on the inside link that ignore redirects.** The source sends the client's traffic back the way it came,
  to the target, and redirects the sender there; a router that took that redirect would keep sending to the target
  after the client moved on. intern here forwards, and so ignores them.
- **Clients reach the VPNKs at the service addresses only.** The VPNKs advertise their other addresses to the client
  (MOBIKE `ADD_6_ADDR`, `ADD_4_ADDR`, the inside ones too). After an address change the client would otherwise reach
  the VPNK at its outside address, past `steer`. The router drops what clients send to the VPNKs' link.
- **The same connections on every VPNK.** The target's charon finds the handed-over SA's connection by its name.
- **A route-based client's XFRM interface on every VPNK**, with the client's networks routed into it. Its if_id may
  differ from VPNK to VPNK: the target sets the CHILD SAs up with its own connection's.
- **The source passive before its record leaves.** An IKE request it answered afterwards would put the target's
  message IDs behind the client's.

## Limits

- **Nothing secures the lines to the router.** Anyone who reaches port 4711 can steer any SA.
- **The handover carries keys in clear** over the inside link, and anyone who reaches `handover`'s port can install
  SAs on a VPNK.
- **`handover` keeps its records in `/run/handover`.** After a reboot it knows only the SAs it saw begin since. A
  restart that outlasts what the socket's receive buffer holds loses charon's messages meanwhile, and a `handover`
  killed in the middle of a move leaves the SA passive at the source, or its detour in place.
- **The source's last packets must reach the client before the target's first.** The detour sees to it, unless a queue
  toward the router on the source is so long that the target's packets, the longer way round, overtake it. With TCP
  filling the link of a GitHub runner, client1 once dropped 32 packets as replayed in six handovers, presumably so.
- **A commit the target answers to neither directly nor when asked** leaves the SA passive at the source: it cannot
  tell whether the target took it.
- **The source waits for intern by the traffic it still gets** before it deletes its copy: at least 2 s, and until
  no packet for the client has taken the detour for 2 s, at most 15 s. Should nothing come for the client for 2 s
  while intern still routes to the source, what comes next is lost.
- **A source may allocate an inbound SPI again that a handed-over SA still uses** elsewhere: both VPNKs then report it,
  and the router steers it to the last one.
- **Not carried:** extended sequence numbers. `handover` refuses such SAs.
- **A move restarts the VPNK's clocks.** The target sets the CHILD SAs up anew, with their whole lifetimes, and
  schedules the IKE SA's rekeying and reauthentication from its activation (`set_state` in `ike_sa.c`): a client moved
  more often than the VPNK's timers is never rekeyed or authenticated anew by the VPNK. A VPNK keeps the jobs it
  scheduled while it held an SA before, though: when the SA comes back, the first of them that is due fires, earlier
  than its own timer. The client's own timers still bound every key. A move waits up to 10 s for a reauthentication
  to finish.
- **No uniqueness across VPNKs.** A client that connects anew at another VPNK without deleting its SA leaves the old
  one there until DPD finds the client gone; until then both VPNKs announce its addresses. Should the old VPNK's
  reauthentication come due meanwhile, the client takes the new IKE SA as responder and keeps SAs at both. One that connects anew at
  the source while it hands the SA over has the source delete its passive copy, but the target may still activate
  it, and keeps it until DPD.
- **No overlapping client networks.** The detour routes by destination in one table: clients of different profiles
  with the same networks (VRFs) would need it per VRF, and an encapsulation that keeps them apart on the inside link.
- **A crash of the router cuts the SAs on VPNKs other than vpnk1** until `spis` has reported them again, up to a
  keepalive interval after the boot. It also empties `steer_clients` and `steer_buckets`: new connections go to vpnk1
  until the operator fills them again.
- **New connections are steered by source address.** Clients behind one NAT always share a bucket. A client of the
  same address that connects while the NAT's address is in `steer_clients` goes to that target too.
- **The hash spreads addresses, not load.** With 16 buckets and few addresses, as in the test, the VPNKs get uneven
  shares.
- **Reauthentication.** strongSwan's client loses a few pings as it authenticates anew (6 or 7 at 10 ms, dropped for
  want of an SA on the client), with or without a handover before. Its new connection goes where `steer_clients` or
  the bucket sends it: elsewhere than the VPNK holding the SA, pings are lost until BGP has followed, about 1 s.
- **Not tested:** clients other than strongSwan's and libreswan, such as those of Windows, macOS, iOS and Android,
  which no NixOS VM runs.
- **Many moves at once take about 1 s each.** charon's ha FIFO drops a command written while it acts on another, and
  `handover` repeats it after 1 s: in `scale`, 188 of 200 `w` repeated, 194 s for the 200 moves.
- **Every VPNK needs the same version of `handover`.** A target from before the question after an unanswered commit
  would take the question for a transfer of the SA it already has active, fail to recreate it and delete it.
- **After an address change, strongSwan's client sends new connections outside the tunnel.** charon's route in table
  220 no longer names the tunnel address as its source, so they leave from the new underlay address. Sockets bound to
  the tunnel address, like the TCP connection, are not affected.
