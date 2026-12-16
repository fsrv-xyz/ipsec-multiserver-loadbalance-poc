package main

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// Routes to the target for the client's addresses, looked up before charon's routes in table 220.
const detours = 210

func detourRules() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		found := false
		for _, rule := range rules {
			found = found || rule.Table == detours && rule.Priority == detours
		}
		if found {
			continue
		}
		rule := netlink.NewRule()
		rule.Family, rule.Table, rule.Priority = family, detours, detours
		if err := netlink.RuleAdd(rule); err != nil {
			return fmt.Errorf("adding the rule for table %d: %w", detours, err)
		}
	}
	return nil
}

// A detour sends what reaches the source for the client's addresses on to the target, unencrypted over the inside
// link: the target encrypts it after all the source had encrypted before, which the client then gets first. Policies
// that let it pass, ahead of charon's, leave those in place, as a packet that found one deleted under it would be lost.
type detour struct {
	routes   []netlink.Route
	bypasses []netlink.XfrmPolicy
}

func reroute(vips []net.IP, target net.IP) (*detour, error) {
	d := &detour{}
	for _, vip := range vips {
		r := netlink.Route{Table: detours, Gw: target}
		from := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		switch {
		case vip.To4() == nil:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(128, 128)}
		case target.To4() != nil:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(32, 32)}
			from = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		default:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(32, 32)}
			r.Gw, r.Via = nil, &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: target}
			from = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		}
		if err := netlink.RouteReplace(&r); err != nil {
			d.clear()
			return nil, fmt.Errorf("routing %s to %s: %w", vip, target, err)
		}
		d.routes = append(d.routes, r)
		bypass := netlink.XfrmPolicy{Src: from, Dst: r.Dst, Dir: netlink.XFRM_DIR_OUT, Priority: 1, Action: netlink.XFRM_POLICY_ALLOW}
		if err := netlink.XfrmPolicyUpdate(&bypass); err != nil {
			d.clear()
			return nil, fmt.Errorf("letting %s pass: %w", vip, err)
		}
		d.bypasses = append(d.bypasses, bypass)
	}
	return d, nil
}

func (d *detour) clear() {
	for _, p := range d.bypasses {
		netlink.XfrmPolicyDel(&p)
	}
	for _, r := range d.routes {
		netlink.RouteDel(&r)
	}
}
