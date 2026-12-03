// Package enforce mirrors the packet filter of a kernel-mode tailnet node into the forward path
// of its network namespace. tailscaled checks a TCP connection against the filter only when the
// connection opens; the mirror checks every packet, so a connection ends when the policy stops
// allowing it.
package enforce

import (
	"net/netip"

	"go4.org/netipx"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

// Plan is what the forward path allows for TCP connections that came from the tailnet.
// The zero Plan allows nothing.
type Plan struct {
	Rules []Rule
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
