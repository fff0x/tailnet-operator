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
