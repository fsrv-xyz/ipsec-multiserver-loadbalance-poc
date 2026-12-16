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
// link: the target encrypts it after all the source had encrypted before, which the client then gets first.
type detour struct {
	routes   []netlink.Route
	policies []netlink.XfrmPolicy
}

func reroute(vips []net.IP, target net.IP) (*detour, error) {
	d := &detour{}
	for _, vip := range vips {
		r := netlink.Route{Table: detours, Gw: target}
		switch {
		case vip.To4() == nil:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(128, 128)}
		case target.To4() != nil:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(32, 32)}
		default:
			r.Dst = &net.IPNet{IP: vip, Mask: net.CIDRMask(32, 32)}
			r.Gw, r.Via = nil, &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: target}
		}
		if err := netlink.RouteReplace(&r); err != nil {
			d.undo()
			return nil, fmt.Errorf("routing %s to %s: %w", vip, target, err)
		}
		d.routes = append(d.routes, r)
	}
	policies, err := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if err != nil {
		d.undo()
		return nil, err
	}
	for _, p := range policies {
		if p.Dir != netlink.XFRM_DIR_OUT || p.Dst == nil || !hosts(vips, p.Dst) {
			continue
		}
		if err := netlink.XfrmPolicyDel(&p); err != nil {
			d.undo()
			return nil, fmt.Errorf("deleting the policy to %s: %w", p.Dst, err)
		}
		d.policies = append(d.policies, p)
	}
	return d, nil
}

func hosts(vips []net.IP, n *net.IPNet) bool {
	ones, bits := n.Mask.Size()
	for _, vip := range vips {
		if ones == bits && n.IP.Equal(vip) {
			return true
		}
	}
	return false
}

// undo gives charon back the policies it installed.
func (d *detour) undo() {
	for _, p := range d.policies {
		p.Index = 0
		netlink.XfrmPolicyAdd(&p)
	}
	d.clear()
}

func (d *detour) clear() {
	for _, r := range d.routes {
		netlink.RouteDel(&r)
	}
}
