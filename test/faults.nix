# Handovers under load, many at once and failing ones, and what clients do to their SAs around them. client2
# authenticates by certificate, client3, behind the NAT over IPv6, by EAP. client5 runs libreswan.
{ prod ? false }:
import ./. {
  inherit prod;
  name = if prod then "faults-prod" else "faults";
  script = ./faults.py;
  clients = {
    client1 = { host = 10; };
    client2 = { host = 20; nat = true; outer = "v4"; auth = "pubkey"; };
    client3 = { host = 30; nat = true; auth = "eap"; };
    client4 = { host = 40; outer = "v4"; };
    client5 = { host = 60; outer = "v4"; libreswan = true; };
  };
}
