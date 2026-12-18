# 200 clients at vpnk1, handed over to vpnk2 at once: loader stands for them, a connection each, as production's VPNKs
# have one per profile. client1 serves the shared setup.
import ./. {
  name = "scale";
  script = ./scale.py;
  prod = true;
  clients = {
    client1 = { host = 10; };
    loader = { host = 70; load = 200; };
  };
}
