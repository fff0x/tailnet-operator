// Package enforce mirrors the packet filter of a kernel-mode tailnet node into the forward path
// of its network namespace. tailscaled checks a TCP connection against the filter only when the
// connection opens; the mirror checks every packet, so a connection ends when the policy stops
// allowing it.
package enforce

import (
	"net/netip"

	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

// Plan is what the forward path allows for TCP connections that came from the tailnet.
// The zero Plan allows nothing.
type Plan struct {
	Rules []Rule
	// Replies are the sources behind the gateway whose reply packets tailscaled would drop on
	// the way into the tunnel; see ReplySources. They are disjoint and ascending. Replies allow
	// no connection: Rules decide that.
	Replies []netipx.IPRange
}

// ReplySources returns the part of the advertised IPv4 routes that lies in the CGNAT range
// 100.64.0.0/10, nil when there is none. tailscaled takes every forwarded packet with such a
// source for a forged tailnet address and drops it before the tunnel, so a host in such a route
// gets the packets of a peer, but its replies are lost. IPv6 has no such rule.
func ReplySources(advertised []netip.Prefix) []netipx.IPRange {
	var routes, cgnat netipx.IPSetBuilder
	for _, p := range advertised {
		if p.Addr().Is4() {
			routes.AddPrefix(p)
		}
	}
	cgnat.AddPrefix(tsaddr.CGNATRange())
	// IPSet drops an invalid prefix and reports it; dropping only narrows what passes.
	limit, _ := cgnat.IPSet()
	routes.Intersect(limit)
	set, _ := routes.IPSet()
	if r := set.Ranges(); len(r) > 0 {
		return r
	}
	return nil
}

// Rule allows the sources to reach the destinations, for one address family.
type Rule struct {
	V6 bool
	// Any is true when the sources are the whole address family; Srcs is then empty.
	Any bool
	// Srcs are disjoint and ascending.
	Srcs []netipx.IPRange
	Dsts []Dst
}

// Dst is a destination network with an inclusive TCP port range.
type Dst struct {
	Net         netip.Prefix
	First, Last uint16
}

// FromMatches reduces the packet filter of a node to its TCP rules, one Rule per match and
// address family. A match without sources or without destinations in a family yields nothing.
//
// ponytail: a source that the filter names by node capability (SrcCaps) is not mirrored, so a
// connection that only such a rule allows is reset. Headscale sends addresses, not capabilities.
// The upgrade path is to resolve capabilities against the peers of the netmap.
func FromMatches(matches []filter.Match) Plan {
	var p Plan
	for _, m := range matches {
		if !m.IPProto.ContainsFunc(func(proto ipproto.Proto) bool { return proto == ipproto.TCP }) {
			continue
		}
		for _, v6 := range []bool{false, true} {
			family := func(a netip.Addr) bool { return a.Is6() == v6 && !a.Is4In6() }
			var b netipx.IPSetBuilder
			for _, src := range m.Srcs {
				if family(src.Addr()) {
					b.AddPrefix(src)
				}
			}
			set, err := b.IPSet()
			if err != nil {
				continue
			}
			r := Rule{V6: v6, Srcs: set.Ranges()}
			for _, dst := range m.Dsts {
				if family(dst.Net.Addr()) {
					r.Dsts = append(r.Dsts, Dst{Net: dst.Net.Masked(), First: dst.Ports.First, Last: dst.Ports.Last})
				}
			}
			if len(r.Srcs) == 0 || len(r.Dsts) == 0 {
				continue
			}
			if len(r.Srcs) == 1 && r.Srcs[0] == netipx.RangeOfPrefix(netip.PrefixFrom(r.Srcs[0].From(), 0)) {
				r.Any, r.Srcs = true, nil
			}
			p.Rules = append(p.Rules, r)
		}
	}
	return p
}

// Targets are the destination networks of a Rule that share one inclusive TCP port range, as
// disjoint, ascending ranges. All is true when they cover the whole address family.
type Targets struct {
	First, Last uint16
	Nets        []netipx.IPRange
	All         bool
}

// targets groups the destinations of r by port range, in the order the ranges first appear. A
// connection matches r exactly when its target address lies in Nets of a group and its target
// port in that group's range.
func (r Rule) targets() []Targets {
	type ports struct{ first, last uint16 }
	builders := map[ports]*netipx.IPSetBuilder{}
	var order []ports
	for _, d := range r.Dsts {
		k := ports{d.First, d.Last}
		if builders[k] == nil {
			builders[k] = &netipx.IPSetBuilder{}
			order = append(order, k)
		}
		builders[k].AddPrefix(d.Net)
	}
	out := make([]Targets, 0, len(order))
	for _, k := range order {
		// IPSet drops an invalid prefix and reports it; dropping only narrows what passes.
		set, _ := builders[k].IPSet()
		nets := set.Ranges()
		all := len(nets) == 1 && nets[0] == netipx.RangeOfPrefix(netip.PrefixFrom(nets[0].From(), 0))
		if all {
			nets = nil
		}
		out = append(out, Targets{First: k.first, Last: k.last, Nets: nets, All: all})
	}
	return out
}
