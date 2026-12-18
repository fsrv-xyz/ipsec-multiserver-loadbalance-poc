# Production's clients and settings: route-based, ESP in UDP, the VPNKs' own rekeys, reauthentications and inactivity
# timeouts. client1 over IPv6, client4 over IPv4 behind the NAT, which authenticates anew break-before-make.
import ./. {
  name = "route";
  script = ./route.py;
  prod = true;
  clients = {
    client1 = { host = 10; route = true; };
    client4 = { host = 40; nat = true; outer = "v4"; route = true; mbb = false; };
  };
}
