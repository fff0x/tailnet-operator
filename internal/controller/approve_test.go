package controller

import (
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// approvals must approve exactly the advertised routes covered by an approver prefix that names one
// of the node's tags, keep existing approvals, and ignore non-tag aliases.
func TestApprovals(t *testing.T) {
	approvers := map[string][]string{
		"10.0.10.0/24": {"tag:fabric"},
		"10.0.20.5/32": {"tag:fabric", "tag:other"},
		"10.0.30.0/24": {"group:netadmins"},
		"not-a-prefix": {"tag:fabric"},
		"10.0.40.0/24": {"tag:other"},
	}
	nodes := []headscale.Node{
		{ID: "1", Tags: []string{"tag:fabric"},
			AvailableRoutes: []string{"10.0.10.7/32", "10.0.20.5/32", "10.0.30.1/32", "10.0.40.1/32", "10.0.0.0/8", "10.0.10.1/32"},
			ApprovedRoutes:  []string{"10.0.10.1/32"}},
		{ID: "2", Tags: []string{"tag:bot"}, AvailableRoutes: []string{"10.0.10.8/32"}},
		{ID: "3", Tags: []string{"tag:fabric"}, AvailableRoutes: []string{"10.0.10.9/32"}, ApprovedRoutes: []string{"10.0.10.9/32"}},
	}
	got := approvals(nodes, approvers, nil, nil, nil)
	if len(got) != 1 {
		t.Fatalf("want delta for node 1 only, got %v", got)
	}
	a := got["1"]
	if want := []string{"10.0.10.7/32", "10.0.20.5/32"}; !slices.Equal(a.Added, want) {
		t.Fatalf("added: got %v, want %v", a.Added, want)
	}
	if want := []string{"10.0.10.1/32", "10.0.10.7/32", "10.0.20.5/32"}; !slices.Equal(a.Routes, want) {
		t.Fatalf("routes: got %v, want %v", a.Routes, want)
	}
}

// The approval of a host route inside egressTargetsWithin goes once no approver covers it, also
// while the node still offers it. Every other approval stays.
func TestApprovalsWithdraw(t *testing.T) {
	sites := []policy.Site{
		{Approvers: []string{"tag:gw"}, Within: []string{"198.51.100.0/28", "2001:db8::/64"}},
		{Approvers: []string{"tag:other"}},
	}
	approvers := map[string][]string{
		"192.0.2.0/24":    {"tag:gw"},
		"198.51.100.1/32": {"tag:gw"},    // has a target
		"198.51.100.2/32": {"tag:other"}, // the target belongs to another site
		"198.51.100.8/30": {"tag:gw"},    // prefix of a site
	}
	for _, tc := range []struct {
		name      string
		tags      []string
		available []string
		approved  string
		withdrawn bool
	}{
		{name: "target gone", approved: "198.51.100.3/32", withdrawn: true},
		{name: "target gone, still offered", available: []string{"198.51.100.3/32"}, approved: "198.51.100.3/32", withdrawn: true},
		{name: "IPv6 target gone", approved: "2001:db8::3/128", withdrawn: true},
		{name: "target of another site", approved: "198.51.100.2/32", withdrawn: true},
		{name: "target exists", approved: "198.51.100.1/32"},
		{name: "inside a site prefix", approved: "198.51.100.9/32"},
		{name: "no host route", approved: "198.51.100.4/31"},
		{name: "outside the networks", approved: "203.0.113.5/32"},
		{name: "router of a site without networks", tags: []string{"tag:other"}, approved: "198.51.100.3/32"},
		{name: "no router", tags: []string{"tag:bot"}, approved: "198.51.100.3/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tags == nil {
				tc.tags = []string{"tag:gw"}
			}
			nodes := []headscale.Node{{ID: "1", Tags: tc.tags, AvailableRoutes: tc.available, ApprovedRoutes: []string{"192.0.2.0/24", tc.approved}}}
			a, changed := approvals(nodes, approvers, nil, sites, nil)["1"]
			if changed != tc.withdrawn {
				t.Fatalf("withdrawn = %v, want %v: %+v", changed, tc.withdrawn, a)
			}
			if changed && (!slices.Equal(a.Removed, []string{tc.approved}) || len(a.Added) != 0 || !slices.Equal(a.Routes, []string{"192.0.2.0/24"})) {
				t.Fatalf("got %+v", a)
			}
			if got := approvals(nodes, approvers, map[string]bool{}, sites, nil); len(got) != 0 {
				t.Fatalf("a node that is no known router was changed: %v", got)
			}
			if got := approvals(nodes, approvers, nil, sites, []string{"1"}); len(got) != 0 {
				t.Fatalf("the node of a gateway that does not plan was changed: %v", got)
			}
		})
	}
	// One write carries both directions.
	a := approvals([]headscale.Node{{ID: "1", Tags: []string{"tag:gw"}, AvailableRoutes: []string{"198.51.100.1/32"}, ApprovedRoutes: []string{"198.51.100.3/32"}}}, approvers, nil, sites, nil)["1"]
	if !slices.Equal(a.Routes, []string{"198.51.100.1/32"}) || !slices.Equal(a.Added, a.Routes) || !slices.Equal(a.Removed, []string{"198.51.100.3/32"}) {
		t.Fatalf("add and withdraw: %+v", a)
	}
}

// A site without advertisedBy.tags is advertised by routeApprovers. The policy approves every
// egress target for those tags, so on such a router the approval lives as long as the target,
// also of a target that gives the site no route (reserved, or taken by an older site).
func TestApprovalsWithdrawRouteApprovers(t *testing.T) {
	const host = "198.51.100.3/32"
	in := policy.Inputs{
		TagOwners: []string{"group:ops"}, RouteApprovers: []string{"tag:fabric"},
		Egresses: []policy.Egress{{Namespace: "ns", Name: "eg", Tag: "tag:eg", Targets: []policy.Target{{CIDR: host, Port: 443}}}},
		Sites:    []policy.Site{{Prefixes: []string{"192.0.2.0/24"}, Approvers: []string{"tag:fabric"}, Within: []string{"198.51.100.0/28"}}},
	}
	nodes := []headscale.Node{{ID: "1", Tags: []string{"tag:fabric"}, ApprovedRoutes: []string{"192.0.2.0/24", host}}}
	withdrawn := func() []string {
		doc, _, err := policy.Render([]byte(`{"tagOwners":{"tag:fabric":[]},"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.7:443"]}]}`), in)
		if err != nil {
			t.Fatal(err)
		}
		approvers, err := policy.Approvers(doc)
		if err != nil {
			t.Fatal(err)
		}
		return approvals(nodes, approvers, nil, in.Sites, nil)["1"].Removed
	}
	if got := withdrawn(); len(got) != 0 {
		t.Fatalf("withdrawn while the target exists: %v", got)
	}
	in.Egresses = nil
	if got := withdrawn(); !slices.Equal(got, []string{host}) {
		t.Fatalf("withdrawn without the target = %v", got)
	}
}

// With a binding only a known router gets routes: the tag alone is not enough, being bound
// without a matching tag is not enough either, and nothing already approved is taken away.
func TestApprovalsNodeBinding(t *testing.T) {
	approvers := map[string][]string{"10.1.0.0/16": {"tag:fabric"}}
	nodes := []headscale.Node{
		{ID: "1", GivenName: "router", Tags: []string{"tag:fabric"}, AvailableRoutes: []string{"10.1.1.0/24"}},
		{ID: "2", GivenName: "copycat", Tags: []string{"tag:fabric"}, AvailableRoutes: []string{"10.1.1.0/24"}},
		{ID: "3", GivenName: "untagged", Tags: []string{"tag:bot"}, AvailableRoutes: []string{"10.1.2.0/24"}},
		{ID: "4", GivenName: "earlier", Tags: []string{"tag:fabric"}, AvailableRoutes: []string{"10.1.3.0/24", "10.1.4.0/24"}, ApprovedRoutes: []string{"10.1.3.0/24"}},
		{ID: "5", GivenName: "quiet", Tags: []string{"tag:fabric"}},
	}
	bound := map[string]bool{"1": true, "3": true}
	got := approvals(nodes, approvers, bound, nil, nil)
	if len(got) != 1 || !slices.Equal(got["1"].Routes, []string{"10.1.1.0/24"}) {
		t.Fatalf("only the bound node with the tag gets its route, got %v", got)
	}
	if got := approvals(nodes, approvers, map[string]bool{}, nil, nil); len(got) != 0 {
		t.Fatalf("an empty binding approves nothing, got %v", got)
	}

	stray := unexpected(nodes, approvers, bound)
	if len(stray) != 2 || stray[0].ID != "2" || stray[0].Approved || stray[1].ID != "4" || !stray[1].Approved ||
		!slices.Equal(stray[1].Routes, []string{"10.1.3.0/24", "10.1.4.0/24"}) {
		t.Fatalf("unexpected advertisers = %+v", stray)
	}
	if got := unexpected(nodes, approvers, nil); got != nil {
		t.Fatalf("binding by tag knows no unexpected advertiser, got %+v", got)
	}
	if got := overlapping(stray, []tnv1.GatewayPrefix{"10.1.4.0/22"}); len(got) != 1 || got[0].ID != "4" {
		t.Fatalf("advertisers overlapping 10.1.4.0/22 = %+v", got)
	}
}

// A router a spoke names is bound only when every one of its tags matches the spoke's patterns.
func TestRouterBinding(t *testing.T) {
	nodes := []headscale.Node{
		{ID: "10", Tags: []string{"tag:gw-prod-2-main"}},
		{ID: "11", Tags: []string{"tag:gw-prod-2-main", "tag:fabric"}}, // carries a hub tag as well
		{ID: "12", Tags: []string{"tag:gw-prod-2-main"}},               // not named by the spoke
	}
	b := &routerBinding{nodes: []string{"1", "99"}, spokes: []spokeRouters{{patterns: []string{"tag:*-prod-2-*"}, ids: []string{"10", "11", "404"}}}}
	got := b.bound(nodes)
	if len(got) != 3 || !got["1"] || !got["99"] || !got["10"] {
		t.Fatalf("bound = %v", got)
	}
	if (*routerBinding)(nil).bound(nodes) != nil {
		t.Fatal("no binding must stay nil (binding by tag)")
	}
}

func TestAdvertiserVerdict(t *testing.T) {
	stray := []advertiser{{ID: "2", Name: "copycat"}, {ID: "4", Name: "earlier", Approved: true}}
	for _, tc := range []struct {
		node, observed bool
		stray          []advertiser
		status         metav1.ConditionStatus
		reason, has    string
	}{
		{false, true, stray, metav1.ConditionFalse, "TagBinding", "by tag"},
		{true, false, nil, metav1.ConditionUnknown, "NotObserved", "not queried"},
		{true, true, nil, metav1.ConditionFalse, "None", "known router"},
		{true, true, stray, metav1.ConditionTrue, "Unbound", "2 node(s) advertise routes their tags allow but are no known router: copycat (node 2), earlier (node 4); 1 of them hold"},
		{true, true, stray[:1], metav1.ConditionTrue, "Unbound", "none of them holds an approved route"},
	} {
		status, reason, msg := advertiserVerdict(tc.node, tc.observed, tc.stray)
		if status != tc.status || reason != tc.reason || !strings.Contains(msg, tc.has) {
			t.Errorf("verdict(%v, %v, %d) = %s/%s %q", tc.node, tc.observed, len(tc.stray), status, reason, msg)
		}
	}
}
