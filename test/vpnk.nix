# A VPN concentrator between the router (outside) and the internal network (inside). Each holds the service addresses
# the clients connect to; the router decides per client which one gets its packets, and spis tells it which SAs are
# here. updown writes the clients' addresses into table 100, BIRD announces them to intern.
{ n, psk, pki, service, clients, prod, ike, esp }:
{ lib, pkgs, ... }:
let
  # Counts the CHILD SAs up per client address: in a reauthentication, the new one comes up before the old goes down.
  # A route-based SA's selectors cover everything: it stands for the client's networks, which this VPNK routes into
  # the SA's XFRM interface, counted per interface and family.
  updown = pkgs.writeShellScript "updown" ''
    exec 9>>/run/updown.lock
    ${pkgs.util-linux}/bin/flock 9
    count=/run/updown-$(echo "$PLUTO_IF_ID_OUT-$PLUTO_PEER_CLIENT" | tr / _)
    case "$PLUTO_IF_ID_OUT:$PLUTO_PEER_CLIENT" in
      :*) routes=$PLUTO_PEER_CLIENT ;;
      *:*:*) routes=$(grep -F : /etc/updown/$PLUTO_IF_ID_OUT) ;;
      *) routes=$(grep -vF : /etc/updown/$PLUTO_IF_ID_OUT) ;;
    esac
    n=$(cat "$count" 2>/dev/null || echo 0)
    case "$PLUTO_VERB" in
      up-client*)
        echo $((n + 1)) > "$count"
        for route in $routes; do
          ${pkgs.iproute2}/bin/ip route replace "$route" dev lo table 100
        done
        ;;
      down-client*)
        if [ "$n" -gt 1 ]; then
          echo $((n - 1)) > "$count"
        else
          rm -f "$count"
          for route in $routes; do
            ${pkgs.iproute2}/bin/ip route del "$route" dev lo table 100
          done
        fi
        ;;
    esac
  '';
  routed = lib.filterAttrs (_: client: client.route) clients;
  # if_id 10n + k for the k-th route-based client: each VPNK numbers its interfaces itself, as production's do.
  ifid = name: 10 * n + 1 + lib.lists.findFirstIndex (other: other == name) null (lib.attrNames routed);
  pooled = lib.filterAttrs (_: client: !client.route && client.load == 0) clients;
  # The connections of the load clients, by name, and their numbers.
  loads = lib.listToAttrs (lib.concatMap (client: map (i: lib.nameValuePair "load${toString i}" i) (lib.range 1 client.load))
    (lib.attrValues clients));
  production = ike // lib.optionalAttrs prod { unique = "replace"; };
in
{
  virtualisation.interfaces = { outside.vlan = 2; inside.vlan = 3; };
  networking.interfaces.lo = {
    ipv6.addresses = [ { address = service.v6; prefixLength = 128; } ];
    ipv4.addresses = [ { address = service.v4; prefixLength = 32; } ];
  };
  networking.interfaces.outside = {
    ipv6.addresses = [ { address = "2001:db8:2::1${toString n}"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.2.1${toString n}"; prefixLength = 24; } ];
  };
  networking.interfaces.inside = {
    ipv6.addresses = [ { address = "2001:db8:3::1${toString n}"; prefixLength = 64; } ];
    ipv4.addresses = [ { address = "10.0.3.1${toString n}"; prefixLength = 24; } ];
  };
  # charon takes a path's own address for valid only as the route's source or on its outgoing link: without it, MOBIKE
  # moves the SA from the service address to the outside one.
  networking.defaultGateway6 = { address = "2001:db8:2::1"; interface = "outside"; source = service.v6; };
  networking.defaultGateway = { address = "10.0.2.1"; interface = "outside"; source = service.v4; };
  boot.kernel.sysctl = { "net.ipv6.conf.all.forwarding" = 1; "net.ipv4.ip_forward" = 1; };

  # python3 for scale, which asks handover for all moves at once from one process.
  environment.systemPackages = [ pkgs.strongswan ] ++ lib.optional (loads != { }) pkgs.python3;
  services.strongswan-swanctl = {
    enable = true;
    # Its own range of inbound ESP SPIs, and a label in its IKE SPIs, by which the router's map tells the VPNKs apart.
    # strongSwan reads the ESP bounds as signed 32-bit numbers and falls back to its default for larger ones, such as
    # 0xc1000000. With route-based clients, a dead client's SA goes after 47 s rather than 165 s.
    strongswan.extraConfig = ''
      charon {
        spi_min = 0x${toString n}0000000
        spi_max = 0x${toString n}fffffff
        spi_mask = 0xf000000000000000
        spi_label = 0x${toString n}000000000000000
        ${lib.optionalString (routed != { }) "retransmit_tries = 3"}
      }
    '';
    # A connection and a pool of one address per family and client identity, the same on every VPNK: a pool hands out
    # its next free address, not the one asked for.
    swanctl = {
      connections = lib.mapAttrs (name: client: {
        # The client expects the same identity whichever VPNK it reaches.
        local.main =
          (if client.auth == "psk" then { auth = "psk"; } else { auth = "pubkey"; certs = [ "${pki}/vpn.test.pem" ]; })
          // { id = "vpn.test"; };
        remote.main = {
          psk = { auth = "psk"; };
          pubkey = { auth = "pubkey"; cacerts = [ "${pki}/ca.pem" ]; };
          eap = { auth = "eap-mschapv2"; };
        }.${client.auth} // { id = name; };
        # Exchanges of the VPNK's own, under way when it hands the SA over.
        dpd_delay = "2s";
        children.${name} = {
          local_ts = [ "::/0" "0.0.0.0/0" ];
          updown = "${updown}";
          # Extended sequence numbers only if the client asks for nothing else.
          esp_proposals = esp.esp_proposals or [ "default" ] ++ [ "aes128gcm16-esn" ];
        } // lib.optionalAttrs client.route {
          remote_ts = [ "::/0" "0.0.0.0/0" ];
          if_id_in = toString (ifid name);
          if_id_out = toString (ifid name);
          # Production's 1 h and 60 min, scaled down.
          rekey_time = "30s";
          inactivity = "10s";
          dpd_action = "clear";
        };
      } // (if client.route then {
        reauth_time = "120s";
        # A reauthentication that meets a CHILD SA closing after its rekey waits up to 15 s (RETRY_INTERVAL), past
        # the default 10 %.
        over_time = "30s";
        rand_time = "12s";
      } else { pools = [ "${name}-v6" "${name}-v4" ]; })
        // production) (lib.filterAttrs (_: client: client.load == 0) clients)
      // lib.mapAttrs (name: _: {
        pools = [ name ];
        local.main = { auth = "psk"; id = "vpn.test"; };
        remote.main = { auth = "psk"; id = name; };
        children.${name} = { local_ts = [ "2001:db8:3::/64" ]; updown = "${updown}"; } // esp;
      } // production) loads;
      pools = lib.concatMapAttrs (name: client: {
        "${name}-v6".addrs = "${client.vip.v6}/128";
        "${name}-v4".addrs = "${client.vip.v4}/32";
      }) pooled // lib.mapAttrs (_: i: { addrs = "2001:db8:300::${toString i}/128"; }) loads;
      secrets.ike = lib.mapAttrs (name: _: psk name)
        (lib.filterAttrs (_: client: client.auth == "psk" && client.load == 0) clients // loads);
      secrets.eap = lib.mapAttrs (name: _: { id.main = name; secret = "move"; })
        (lib.filterAttrs (_: client: client.auth == "eap") clients);
    };
  };

  # Per route-based client an XFRM interface and the routes of its networks into it.
  systemd.services.xfrm = lib.mkIf (routed != { }) {
    wantedBy = [ "multi-user.target" "strongswan-swanctl.service" ];
    before = [ "strongswan-swanctl.service" ];
    after = [ "network.target" ];
    path = [ pkgs.iproute2 ];
    serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
    script = lib.concatStrings (lib.mapAttrsToList (name: client: ''
      ip link add xfrm-${name} type xfrm dev outside if_id ${toString (ifid name)}
      ip link set xfrm-${name} addrgenmode none
      ip link set xfrm-${name} up
      ip -6 route add ${client.net.v6} dev xfrm-${name}
      ip -4 route add ${client.net.v4} dev xfrm-${name}
    '') routed);
  };
  environment.etc = {
    "swanctl/private/vpn.test.pem".source = "${pki}/vpn.test.key";
  } // lib.mapAttrs' (name: client: lib.nameValuePair "updown/${toString (ifid name)}" {
    text = "${client.net.v6}\n${client.net.v4}\n";
  }) routed;

  services.spis = { router = "[2001:db8:2::1]:4711"; mark = 100 + n; };
  services.handover = { enable = true; listen = "[2001:db8:3::1${toString n}]:4712"; };
  # Only the other VPNKs: a client reaches the inside addresses through its tunnel too.
  networking.nftables = {
    enable = true;
    tables.handover = {
      family = "inet";
      content = ''
        chain input {
          type filter hook input priority filter;
          tcp dport 4712 ip6 saddr != 2001:db8:3::/64 drop
          tcp dport 4712 meta nfproto ipv4 drop
        }
      '';
    };
  };

  services.bird = {
    enable = true;
    config = ''
      router id 10.0.0.${toString n};

      protocol device {}

      protocol kernel { kernel table 100; learn; scan time 5; ipv6 { import all; export none; }; }
      protocol kernel { kernel table 100; learn; scan time 5; ipv4 { import all; export none; }; }

      protocol bgp intern {
        local as 65001;
        neighbor 2001:db8:3::1 as 65000;
        ipv6 { import none; export where source = RTS_INHERIT; };
      }

      protocol bgp intern_v4 {
        local as 65001;
        neighbor 10.0.3.1 as 65000;
        ipv4 { import none; export where source = RTS_INHERIT; };
      }
    '';
  };
}
