# client1 (IPv6) and client4 (IPv4) move from vpnk1 to vpnk2, vpnk3 and back to vpnk1, keeping their SAs, while pings
# and a TCP connection run through the tunnel: the old VPNK hands the SAs over to the next, the router follows their
# SPIs. client2 stays on vpnk1 untouched, behind an IPv4 NAT it shares with client3, which moves too.
{ prod ? false }:
import ./. {
  inherit prod;
  name = if prod then "move-prod" else "move";
  script = ./move.py;
  clients = {
    client1 = { host = 10; };
    client2 = { host = 20; nat = true; outer = "v4"; };
    client3 = { host = 30; nat = true; outer = "v4"; };
    client4 = { host = 40; outer = "v4"; };
  };
}
