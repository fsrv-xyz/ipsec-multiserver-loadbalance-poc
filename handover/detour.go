package main

import (
	"fmt"
	"log"
	"net"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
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
// A route-based SA's policies carry an if_id, which forwarded packets never match: there the bypass policies count
// the detour's packets for drain only.
type detour struct {
	routes   []netlink.Route
	bypasses []netlink.XfrmPolicy
}

// addresses are the client's: its virtual IPs, and the networks routed into the XFRM interfaces of its CHILD SAs.
func addresses(sa ikeSA) ([]*net.IPNet, error) {
	var dsts []*net.IPNet
	for _, vip := range sa.vips {
		bits := 128
		if vip.To4() != nil {
			bits = 32
		}
		dsts = append(dsts, &net.IPNet{IP: vip, Mask: net.CIDRMask(bits, bits)})
	}
	if len(sa.ifids) == 0 {
		return dsts, nil
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	for _, link := range links {
		if x, ok := link.(*netlink.Xfrmi); !ok || !slices.Contains(sa.ifids, x.Ifid) {
			continue
		}
		routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			// The kernel's own, as the link's fe80::/64, are no client's.
			if r.Dst != nil && r.Protocol != unix.RTPROT_KERNEL {
				dsts = append(dsts, r.Dst)
			}
		}
	}
	return dsts, nil
}

func reroute(dsts []*net.IPNet, target net.IP) (*detour, error) {
	d := &detour{}
	for _, dst := range dsts {
		r := netlink.Route{Table: detours, Gw: target, Dst: dst}
		from := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		if dst.IP.To4() != nil {
			from = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			if target.To4() == nil {
				r.Gw, r.Via = nil, &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: target}
			}
		}
		if err := netlink.RouteReplace(&r); err != nil {
			d.clear()
			return nil, fmt.Errorf("routing %s to %s: %w", dst, target, err)
		}
		d.routes = append(d.routes, r)
		bypass := netlink.XfrmPolicy{
			Src: from, Dst: r.Dst, Dir: netlink.XFRM_DIR_OUT, Priority: 1, Action: netlink.XFRM_POLICY_ALLOW,
			// For unmarked packets, which all are: a policy of charon's mark and selector it would replace, whatever the
			// priority (xfrm_policy_insert_list), and deleting it later would leave the SA without one.
			Mark: &netlink.XfrmMark{Value: 0, Mask: 0xffffffff},
		}
		if err := netlink.XfrmPolicyUpdate(&bypass); err != nil {
			d.clear()
			return nil, fmt.Errorf("letting %s pass: %w", dst, err)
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

// drain waits until no packet for the client has taken the detour for quiet, at least for min and at most for max:
// the routers may still send some to the source after it took its routes down.
func (d *detour) drain(min, quiet, max time.Duration) {
	start := time.Now()
	for ; time.Since(start) < max; time.Sleep(100 * time.Millisecond) {
		used, err := d.used()
		if err != nil {
			log.Print(err)
			return
		}
		if time.Since(start) >= min && time.Since(used) >= quiet {
			return
		}
	}
	log.Printf("the detour still carried packets after %s", max)
}

// used tells when a packet last took one of the detour's policies, to the second: the kernel counts no more for a
// policy that only lets packets pass.
func (d *detour) used() (time.Time, error) {
	req := nl.NewNetlinkRequest(nl.XFRM_MSG_GETPOLICY, unix.NLM_F_DUMP)
	msgs, err := req.Execute(unix.NETLINK_XFRM, nl.XFRM_MSG_NEWPOLICY)
	if err != nil {
		return time.Time{}, err
	}
	var last uint64
	for _, m := range msgs {
		info := nl.DeserializeXfrmUserpolicyInfo(m)
		if info.Priority != 1 || info.Dir != uint8(netlink.XFRM_DIR_OUT) {
			continue
		}
		for _, p := range d.bypasses {
			if info.Sel.Daddr.ToIP().Equal(p.Dst.IP) && info.Curlft.UseTime > last {
				last = info.Curlft.UseTime
			}
		}
	}
	return time.Unix(int64(last), 0), nil
}
