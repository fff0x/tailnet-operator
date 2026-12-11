package enforce

import (
	"net/netip"
	"reflect"
	"testing"

	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

func ranges(t *testing.T, s ...string) []netipx.IPRange {
	t.Helper()
	var out []netipx.IPRange
	for _, v := range s {
		r, err := netipx.ParseIPRange(v)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func dst(net string, first, last uint16) Dst {
	return Dst{Net: netip.MustParsePrefix(net), First: first, Last: last}
}

// The plan is derived from the rules as the control server sends them, through the same
// conversion tailscaled uses.
func TestFromMatches(t *testing.T) {
	tcp, udp := []int{int(ipproto.TCP)}, []int{int(ipproto.UDP)}
	ports := func(ip string, first, last uint16) tailcfg.NetPortRange {
		return tailcfg.NetPortRange{IP: ip, Ports: tailcfg.PortRange{First: first, Last: last}}
	}
	for _, tc := range []struct {
		name  string
		rules []tailcfg.FilterRule
		want  Plan
	}{
		{"nothing allowed", nil, Plan{}},
		{"one grant", []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.5"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 443, 443)}, IPProto: tcp}},
			Plan{Rules: []Rule{{Srcs: ranges(t, "100.64.0.5-100.64.0.5"), Dsts: []Dst{dst("192.0.2.10/32", 443, 443)}}}}},
		{"default protocols include tcp, port range", []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.5"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.0/24", 8000, 8999)}}},
			Plan{Rules: []Rule{{Srcs: ranges(t, "100.64.0.5-100.64.0.5"), Dsts: []Dst{dst("192.0.2.0/24", 8000, 8999)}}}}},
		{"sources merge into disjoint ranges", []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.6", "100.64.0.0/30", "100.64.0.4", "100.64.0.2", "100.64.1.0/24"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 22, 22)}, IPProto: tcp}},
			Plan{Rules: []Rule{{Srcs: ranges(t, "100.64.0.0-100.64.0.4", "100.64.0.6-100.64.0.6", "100.64.1.0-100.64.1.255"), Dsts: []Dst{dst("192.0.2.10/32", 22, 22)}}}}},
		{"families are separate", []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.5", "fd7a:115c:a1e0::5"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 443, 443), ports("2001:db8::10", 443, 443)}, IPProto: tcp}},
			Plan{Rules: []Rule{
				{Srcs: ranges(t, "100.64.0.5-100.64.0.5"), Dsts: []Dst{dst("192.0.2.10/32", 443, 443)}},
				{V6: true, Srcs: ranges(t, "fd7a:115c:a1e0::5-fd7a:115c:a1e0::5"), Dsts: []Dst{dst("2001:db8::10/128", 443, 443)}},
			}}},
		{"a source without a destination of its family yields nothing", []tailcfg.FilterRule{{SrcIPs: []string{"fd7a:115c:a1e0::5"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 443, 443)}, IPProto: tcp}}, Plan{}},
		{"every source", []tailcfg.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []tailcfg.NetPortRange{ports("*", 0, 65535)}, IPProto: tcp}},
			Plan{Rules: []Rule{
				{Any: true, Dsts: []Dst{dst("0.0.0.0/0", 0, 65535)}},
				{V6: true, Any: true, Dsts: []Dst{dst("::/0", 0, 65535)}},
			}}},
		{"udp rule ignored", []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.5"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 53, 53)}, IPProto: udp}}, Plan{}},
		{"capability source left out", []tailcfg.FilterRule{
			{SrcIPs: []string{"cap:example.com/cap/admin"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.10", 22, 22)}, IPProto: tcp},
			{SrcIPs: []string{"cap:example.com/cap/admin", "100.64.0.7"}, DstPorts: []tailcfg.NetPortRange{ports("192.0.2.11", 22, 22)}, IPProto: tcp}},
			Plan{Rules: []Rule{{Srcs: ranges(t, "100.64.0.7-100.64.0.7"), Dsts: []Dst{dst("192.0.2.11/32", 22, 22)}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := filter.MatchesFromFilterRules(tc.rules)
			if err != nil {
				t.Fatal(err)
			}
			if got := FromMatches(matches); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// The rule: a reply passes only from an advertised IPv4 route, and only from the part of it that
// lies in 100.64.0.0/10.
func TestReplySources(t *testing.T) {
	for _, tc := range []struct {
		name       string
		advertised []string
		want       []netipx.IPRange
	}{
		{"nothing advertised", nil, nil},
		{"routes in the range stay", []string{"100.78.16.0/20", "100.84.0.0/14"}, ranges(t, "100.78.16.0-100.78.31.255", "100.84.0.0-100.87.255.255")},
		{"other routes and ipv6 are left out", []string{"10.0.0.0/8", "172.16.12.0/24", "fd7a:115c:a1e0::/48", "::ffff:100.84.0.0/110", ""}, nil},
		{"a wider route is cut to the range", []string{"100.0.0.0/8"}, ranges(t, "100.64.0.0-100.127.255.255")},
		{"the default route is cut to the range", []string{"0.0.0.0/0", "::/0"}, ranges(t, "100.64.0.0-100.127.255.255")},
		{"overlapping and adjacent routes merge", []string{"100.84.0.0/14", "100.84.33.0/24", "100.88.0.0/14", "10.90.0.0/16"}, ranges(t, "100.84.0.0-100.91.255.255")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var advertised []netip.Prefix
			for _, s := range tc.advertised {
				if s == "" { // the zero prefix is invalid and yields nothing
					advertised = append(advertised, netip.Prefix{})
					continue
				}
				advertised = append(advertised, netip.MustParsePrefix(s))
			}
			if got := ReplySources(advertised); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("\n got %v\nwant %v", got, tc.want)
			}
		})
	}
}

// The rule: grouping by port range allows a target address and port exactly when one
// destination of the rule allows them.
func TestTargetsMatchDestinations(t *testing.T) {
	for name, r := range map[string]Rule{
		"overlapping prefixes and two port ranges": {Dsts: []Dst{
			dst("10.0.0.0/24", 5432, 5432), dst("10.0.0.7/32", 5432, 5432), dst("10.0.0.0/30", 443, 443),
			dst("10.0.1.0/25", 5432, 5432), dst("10.0.0.128/25", 8000, 8100), dst("10.0.2.9/32", 443, 443)}},
		"whole family": {Dsts: []Dst{dst("0.0.0.0/0", 22, 22), dst("10.0.0.1/32", 0, 0xffff)}},
		"ipv6":         {V6: true, Dsts: []Dst{dst("2001:db8::/120", 80, 81), dst("2001:db8::5/128", 443, 443), dst("2001:db8:1::/64", 80, 81)}},
	} {
		t.Run(name, func(t *testing.T) {
			groups := r.targets()
			addrs := []string{"10.0.0.0", "10.0.0.3", "10.0.0.4", "10.0.0.7", "10.0.0.127", "10.0.0.128", "10.0.0.255",
				"10.0.1.0", "10.0.1.127", "10.0.1.128", "10.0.2.9", "10.0.2.10", "192.0.2.1", "0.0.0.0", "255.255.255.255"}
			if r.V6 {
				addrs = []string{"2001:db8::", "2001:db8::5", "2001:db8::ff", "2001:db8::100", "2001:db8:1::1", "2001:db8:2::", "::"}
			}
			for _, s := range addrs {
				a := netip.MustParseAddr(s)
				for _, port := range []uint16{0, 22, 80, 81, 82, 443, 5432, 7999, 8000, 8050, 8100, 8101, 0xffff} {
					want := false
					for _, d := range r.Dsts {
						want = want || (d.Net.Contains(a) && d.First <= port && port <= d.Last)
					}
					got := false
					for _, g := range groups {
						in := g.All
						for _, n := range g.Nets {
							in = in || n.Contains(a)
						}
						got = got || (in && g.First <= port && port <= g.Last)
					}
					if got != want {
						t.Fatalf("%s:%d: groups allow %t, destinations %t (groups %+v)", a, port, got, want, groups)
					}
				}
			}
		})
	}
	if g := (Rule{Dsts: []Dst{dst("0.0.0.0/0", 22, 22)}}).targets(); len(g) != 1 || !g[0].All || g[0].Nets != nil {
		t.Fatalf("whole family = %+v", g)
	}
	if g := (Rule{Dsts: []Dst{dst("10.0.0.0/25", 1, 1), dst("10.0.0.128/25", 1, 1)}}).targets(); len(g) != 1 || len(g[0].Nets) != 1 || g[0].Nets[0].String() != "10.0.0.0-10.0.0.255" {
		t.Fatalf("adjacent prefixes not merged: %+v", g)
	}
}
