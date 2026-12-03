package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const base = `{
  // comments survive parsing, not rendering
  "groups": {"group:operator": ["alice@"], "group:ops": ["ops@"], "group:shop": ["shop@"]},
  "tagOwners": {
    "tag:fabric": ["group:operator"],
    "tag:egress-legacy": ["group:legacy"],
  },
  "hosts": {"site-dns": "10.0.0.53/32"},
  "autoApprovers": {"routes": {"10.0.0.0/24": ["tag:fabric"], "10.0.10.20/32": ["tag:other"]}},
  "grants": [
    {"src": ["autogroup:member"], "dst": ["site-dns"], "ip": ["udp:53"]},
  ],
  "ssh": [{"action": "accept", "src": ["group:operator"], "dst": ["autogroup:self"], "users": ["root"]}],
  "randomizeClientPort": true,
}`

var inputs = Inputs{
	TagOwners:              []string{"group:operator"},
	RouteApprovers:         []string{"tag:fabric"},
	IngressSourceAllowlist: []string{"group:*"},
	Egresses: []Egress{
		{Tag: "tag:egress-billing-dev", Targets: []Target{
			{CIDR: "10.0.10.20/32", Port: 1521},
			{CIDR: "10.0.10.21/32", Port: 1521},
			{CIDR: "10.0.20.10/32", Port: 5672},
		}},
		{Tag: "tag:egress-legacy", Targets: []Target{{CIDR: "10.0.10.20/32", Port: 1521}}},
	},
	Ingresses: []Ingress{
		{Tag: "tag:ingress-shop", AllowFrom: []string{"group:shop"}, Ports: []int32{443, 443, 8443}},
		{Tag: "tag:ingress-bad", AllowFrom: []string{"tag:bot"}, Ports: []int32{22}},
	},
}

func TestRender(t *testing.T) {
	out, sum, err := Render([]byte(base), inputs)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	// tagOwners: legacy tag kept with its base owner; three new tags declared.
	owners := doc["tagOwners"].(map[string]any)
	if got := owners["tag:egress-legacy"].([]any)[0]; got != "group:legacy" {
		t.Fatalf("base tagOwner overwritten: %v", got)
	}
	for _, tag := range []string{"tag:egress-billing-dev", "tag:ingress-shop", "tag:ingress-bad"} {
		if got := owners[tag].([]any)[0]; got != "group:operator" {
			t.Fatalf("tag %s owner = %v", tag, got)
		}
	}
	if sum.Tags != 3 {
		t.Fatalf("tags added = %d", sum.Tags)
	}
	// autoApprovers: existing approver kept and extended; new /32s added; /24 untouched.
	routes := doc["autoApprovers"].(map[string]any)["routes"].(map[string]any)
	if got := routes["10.0.10.20/32"].([]any); len(got) != 2 || got[0] != "tag:other" || got[1] != "tag:fabric" {
		t.Fatalf("10.0.10.20/32 approvers = %v", got)
	}
	if _, ok := routes["10.0.20.10/32"]; !ok || len(routes) != 4 || sum.Routes != 3 {
		t.Fatalf("routes = %v (added %d)", routes, sum.Routes)
	}
	// grants: base kept first; billing-dev → 2 grants (per port), legacy → 1, shop → 1, bad → denied.
	grants := doc["grants"].([]any)
	if len(grants) != 5 || sum.Grants != 4 {
		t.Fatalf("grants = %d (added %d): %s", len(grants), sum.Grants, out)
	}
	g1 := grants[1].(map[string]any)
	if g1["src"].([]any)[0] != "tag:egress-billing-dev" || len(g1["dst"].([]any)) != 2 || g1["ip"].([]any)[0] != "tcp:1521" {
		t.Fatalf("grant[1] = %v", g1)
	}
	shop := grants[4].(map[string]any)
	if shop["dst"].([]any)[0] != "tag:ingress-shop" || len(shop["ip"].([]any)) != 2 {
		t.Fatalf("shop grant = %v", shop)
	}
	if len(sum.Denied) != 1 || sum.Denied[0] != "tag:ingress-bad" {
		t.Fatalf("denied = %v", sum.Denied)
	}
	// Unknown blocks pass through.
	if doc["randomizeClientPort"] != true || len(doc["ssh"].([]any)) != 1 || doc["hosts"] == nil {
		t.Fatalf("passthrough lost: %s", out)
	}
	if strings.Contains(string(out), "//") {
		t.Fatal("comments must not survive rendering")
	}

	// Idempotent: rendering the rendered document adds nothing.
	again, sum2, err := Render(out, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if sum2.Tags+sum2.Grants+sum2.Routes != 0 || string(again) != string(out) {
		t.Fatalf("second render changed the document: %+v", sum2)
	}
	// Normalize ignores formatting.
	n1, _ := Normalize(out)
	n2, _ := Normalize([]byte(" " + strings.ReplaceAll(string(out), "\n", "\n\n")))
	if n1 != n2 || Hash(n1) != Hash(n2) || len(Hash(n1)) != 64 {
		t.Fatal("normalize not canonical")
	}
}

// The rule: without policy.tagOwners every generated tag is declared with an empty owner list
// (not null, not missing), in the full render and in a fragment. A tag the base declares keeps the
// owners of the base.
func TestRenderWithoutTagOwners(t *testing.T) {
	// owners returns the owner list of a tag; ok is false for a missing tag and for null.
	owners := func(out []byte, tag string) (list []any, ok bool) {
		var doc struct {
			TagOwners map[string]any `json:"tagOwners"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		list, ok = doc.TagOwners[tag].([]any)
		return list, ok
	}
	in := inputs
	in.TagOwners = nil
	out, _, err := Render([]byte(base), in)
	if err != nil {
		t.Fatal(err)
	}
	for tag, want := range map[string]int{"tag:egress-billing-dev": 0, "tag:ingress-shop": 0, "tag:egress-legacy": 1, "tag:fabric": 1} {
		if got, ok := owners(out, tag); !ok || len(got) != want {
			t.Errorf("%s owners = %v (list %v), want %d entries", tag, got, ok, want)
		}
	}
	spoke := spokeInputs
	spoke.TagOwners = nil
	frag, _, err := RenderFragment(spoke)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := owners(frag, "tag:egress-spoke-db"); !ok || len(got) != 0 {
		t.Errorf("fragment tag owners = %v (list %v), want an empty list", got, ok)
	}
}

// The rule: an L4 list, when set, replaces the general allowlist for an ingress marked L4 and for
// no other. Without the list, the general allowlist holds for both.
func TestRenderIngressSourceAllowlistL4(t *testing.T) {
	in := Inputs{
		IngressSourceAllowlist: []string{"group:*", "autogroup:member"},
		Ingresses: []Ingress{
			{Tag: "tag:ingress-ssh", AllowFrom: []string{"autogroup:member"}, Ports: []int32{22}, L4: true},
			{Tag: "tag:ingress-web", AllowFrom: []string{"autogroup:member"}, Ports: []int32{443}},
		},
	}
	_, sum, err := Render([]byte(base), in)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Grants != 2 || len(sum.Denied) != 0 {
		t.Fatalf("without the L4 list: %+v", sum)
	}
	in.IngressSourceAllowlistL4 = []string{"group:*"}
	out, sum, err := Render([]byte(base), in)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Grants != 1 || len(sum.Denied) != 1 || sum.Denied[0] != "tag:ingress-ssh" {
		t.Fatalf("with the L4 list: %+v", sum)
	}
	if strings.Contains(string(out), "tcp:22") {
		t.Fatalf("the L4 ingress was granted:\n%s", out)
	}
	// The same selection holds for a spoke's fragment.
	_, fsum, err := RenderFragment(in)
	if err != nil || fsum.Grants != 1 || len(fsum.Denied) != 1 {
		t.Fatalf("fragment with the L4 list: %+v, %v", fsum, err)
	}
	// An L4 ingress with a source that the L4 list admits is rendered.
	in.Ingresses[0].AllowFrom = []string{"group:ops"}
	if _, sum, _ := Render([]byte(base), in); sum.Grants != 2 || len(sum.Denied) != 0 {
		t.Fatalf("admitted L4 source: %+v", sum)
	}
}

func TestRenderGuards(t *testing.T) {
	if _, _, err := Render([]byte(`{"tagOwners": {}}`), inputs); !errors.Is(err, ErrEmpty) {
		t.Fatalf("empty base: %v", err)
	}
	if _, _, err := Render([]byte(`{"grants": [{}]}`), inputs); !errors.Is(err, ErrEmpty) {
		t.Fatalf("no tagOwners: %v", err)
	}
	if _, _, err := Render([]byte(`not json`), inputs); !errors.Is(err, ErrBaseInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	if _, _, err := Render([]byte(`[]`), inputs); !errors.Is(err, ErrBaseInvalid) {
		t.Fatalf("array: %v", err)
	}
}

func TestParserRedactsInvalidLiterals(t *testing.T) {
	const secret = "synthetic-credential-do-not-emit"
	doc := []byte(`{"value":"` + secret + `\q"}`)
	for _, check := range []struct {
		name string
		call func() error
	}{
		{"render", func() error { _, _, err := Render(doc, inputs); return err }},
		{"normalize", func() error { _, err := Normalize(doc); return err }},
		{"approvers", func() error { _, err := Approvers(doc); return err }},
	} {
		t.Run(check.name, func(t *testing.T) {
			err := check.call()
			if !errors.Is(err, ErrBaseInvalid) {
				t.Fatal("invalid literal must retain its error classification")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("parser disclosed an input literal (output withheld)")
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	if !Allowed("group:shop", []string{"group:*"}) || Allowed("tag:bot", []string{"group:*"}) || Allowed("group:x", nil) {
		t.Fatal("glob allowlist wrong")
	}
}

func TestApprovers(t *testing.T) {
	got, err := Approvers([]byte(`{ // hujson
  "autoApprovers": { "routes": { "10.0.0.0/24": ["tag:fabric"], "10.1.1.1/32": ["tag:a", "group:b"] } },
}`))
	if err != nil || len(got) != 2 || len(got["10.1.1.1/32"]) != 2 || got["10.0.0.0/24"][0] != "tag:fabric" {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := Approvers([]byte(`{"grants": []}`)); err != nil || len(got) != 0 {
		t.Fatalf("missing block: got %v, %v", got, err)
	}
}

func TestRenderGateways(t *testing.T) {
	in := Inputs{
		TagOwners: []string{"group:operator"}, RouteApprovers: []string{"tag:fabric"},
		Gateways: []Gateway{
			{Tags: []string{"tag:site", "tag:fabric"}, Routes: []string{"10.0.0.0/24", "198.51.100.0/28", "10.0.10.20/32"}},
			{Tags: []string{"tag:fabric"}, Routes: []string{"198.51.100.0/28"}}, // same prefix, same tag: no change
		},
	}
	out, sum, err := Render([]byte(base), in)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	owners := doc["tagOwners"].(map[string]any)
	if got := owners["tag:site"].([]any); len(got) != 1 || got[0] != "group:operator" || owners["tag:fabric"].([]any)[0] != "group:operator" || sum.Tags != 1 {
		t.Fatalf("gateway tags not declared exactly once without touching base owners: %v (added %d)", owners, sum.Tags)
	}
	routes := doc["autoApprovers"].(map[string]any)["routes"].(map[string]any)
	approvers := func(cidr string) string {
		var s []string
		for _, a := range routes[cidr].([]any) {
			s = append(s, a.(string))
		}
		return strings.Join(s, ",")
	}
	// base approver kept first, gateway tags merged in; new prefixes get only the gateway tags.
	if approvers("10.0.0.0/24") != "tag:fabric,tag:site" || approvers("198.51.100.0/28") != "tag:fabric,tag:site" || approvers("10.0.10.20/32") != "tag:other,tag:fabric,tag:site" {
		t.Fatalf("gateway approvers = %v", routes)
	}
	if sum.Routes != 3 {
		t.Fatalf("routes added = %d", sum.Routes)
	}
	again, _, err := Render([]byte(base), in)
	if err != nil || string(again) != string(out) {
		t.Fatal("render is not deterministic")
	}
	// A gateway must not change what the policy says about other prefixes.
	plain, _, _ := Render([]byte(base), Inputs{TagOwners: in.TagOwners, RouteApprovers: in.RouteApprovers})
	var before map[string]any
	_ = json.Unmarshal(plain, &before)
	if len(before["autoApprovers"].(map[string]any)["routes"].(map[string]any)) != 2 {
		t.Fatal("fixture drifted")
	}
}

func TestRenderSites(t *testing.T) {
	plain, _, err := Render([]byte(base), inputs)
	if err != nil {
		t.Fatal(err)
	}
	// No sites: the document is byte-identical to the pre-site render, so upgrading never writes.
	withEmpty := inputs
	withEmpty.Sites = []Site{}
	same, _, _ := Render([]byte(base), withEmpty)
	if string(same) != string(plain) {
		t.Fatal("empty Sites changed the rendered policy")
	}

	in := inputs
	in.Sites = []Site{
		{Prefixes: []string{"10.1.1.0/24", "10.0.0.0/24"}, Approvers: []string{"tag:fabric"}}, // second prefix already in base: no change
		{Prefixes: []string{"100.100.16.0/20"}, Approvers: []string{"tag:mgmt-router", "tag:fabric"}},
	}
	out, sum, err := Render([]byte(base), in)
	if err != nil {
		t.Fatal(err)
	}
	aps, _ := Approvers(out)
	if strings.Join(aps["10.1.1.0/24"], ",") != "tag:fabric" || strings.Join(aps["10.0.0.0/24"], ",") != "tag:fabric" || strings.Join(aps["100.100.16.0/20"], ",") != "tag:fabric,tag:mgmt-router" {
		t.Fatalf("site approvers = %v", aps)
	}
	// Sites add approvers only: tagOwners and grants are untouched.
	var withSites, without map[string]any
	_ = json.Unmarshal(out, &withSites)
	_ = json.Unmarshal(plain, &without)
	if len(withSites["grants"].([]any)) != len(without["grants"].([]any)) || len(withSites["tagOwners"].(map[string]any)) != len(without["tagOwners"].(map[string]any)) {
		t.Fatal("sites changed grants or tagOwners")
	}
	_, plainSum, _ := Render([]byte(base), inputs)
	if sum.Routes != plainSum.Routes+2 {
		t.Fatalf("routes added = %d, want %d", sum.Routes, plainSum.Routes+2)
	}
}

// spokeInputs is a second cluster's CRs: its own tags, an egress target and an ingress.
var spokeInputs = Inputs{
	TagOwners:              []string{"group:operator"},
	RouteApprovers:         []string{"tag:fabric"},
	IngressSourceAllowlist: []string{"group:*"},
	Egresses:               []Egress{{Tag: "tag:egress-spoke-db", Targets: []Target{{CIDR: "10.9.0.5/32", Port: 5432}}}},
	Ingresses:              []Ingress{{Tag: "tag:ingress-spoke-api", AllowFrom: []string{"group:ops"}, Ports: []int32{443}}},
}

func TestRenderFragment(t *testing.T) {
	out, sum, err := RenderFragment(spokeInputs)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	// Only the three additive blocks, nothing else (no acls/groups/ssh/hosts).
	if len(doc) != 3 || doc["acls"] != nil || doc["groups"] != nil {
		t.Fatalf("fragment carried unexpected keys: %s", out)
	}
	owners := doc["tagOwners"].(map[string]any)
	if len(owners) != 2 || owners["tag:egress-spoke-db"].([]any)[0] != "group:operator" {
		t.Fatalf("fragment tagOwners = %v", owners)
	}
	routes := doc["autoApprovers"].(map[string]any)["routes"].(map[string]any)
	if len(routes) != 1 || routes["10.9.0.5/32"].([]any)[0] != "tag:fabric" {
		t.Fatalf("fragment routes = %v", routes)
	}
	if len(doc["grants"].([]any)) != 2 || sum.Tags != 2 || sum.Grants != 2 || sum.Routes != 1 {
		t.Fatalf("fragment summary = %+v", sum)
	}
	// Deterministic and allowlist-aware: a denied source never reaches the fragment.
	again, _, _ := RenderFragment(spokeInputs)
	if string(again) != string(out) {
		t.Fatal("RenderFragment not deterministic")
	}
	denied := spokeInputs
	denied.IngressSourceAllowlist = nil
	_, dsum, _ := RenderFragment(denied)
	if dsum.Grants != 1 || len(dsum.Denied) != 1 {
		t.Fatalf("denied ingress leaked into fragment: %+v", dsum)
	}
}

func TestRenderWithFragments(t *testing.T) {
	frag, _, err := RenderFragment(spokeInputs)
	if err != nil {
		t.Fatal(err)
	}
	out, sum, err := Render([]byte(base), inputs, frag)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	// The spoke's tags, route and grants are now in the hub render.
	owners := doc["tagOwners"].(map[string]any)
	if owners["tag:egress-spoke-db"] == nil || owners["tag:ingress-spoke-api"] == nil {
		t.Fatalf("spoke tags not merged: %v", owners)
	}
	routes := doc["autoApprovers"].(map[string]any)["routes"].(map[string]any)
	if routes["10.9.0.5/32"] == nil {
		t.Fatalf("spoke route not merged: %v", routes)
	}
	base0, base0Sum, _ := Render([]byte(base), inputs)
	var baseDoc map[string]any
	_ = json.Unmarshal(base0, &baseDoc)
	if len(doc["grants"].([]any)) != len(baseDoc["grants"].([]any))+2 || sum.Grants != base0Sum.Grants+2 {
		t.Fatalf("spoke grants not merged: %d vs %d", len(doc["grants"].([]any)), len(baseDoc["grants"].([]any)))
	}

	// Base wins: a fragment re-declaring a base-owned tag does not overwrite it.
	collide := []byte(`{"tagOwners":{"tag:egress-legacy":["group:evil"]},"grants":[]}`)
	out2, _, err := Render([]byte(base), inputs, collide)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(out2, &doc)
	if doc["tagOwners"].(map[string]any)["tag:egress-legacy"].([]any)[0] != "group:legacy" {
		t.Fatal("fragment overwrote a base tagOwner")
	}

	// Idempotent: merging the same fragment twice adds nothing the second time, but both count.
	dup, dupSum, _ := Render([]byte(base), inputs, frag, frag)
	if string(dup) != string(out) || dupSum.Grants != sum.Grants || sum.Fragments != 1 || dupSum.Fragments != 2 {
		t.Fatalf("duplicate fragment changed the render: %+v / %+v", sum, dupSum)
	}

	// Fail closed on a foreign key or a non-object fragment.
	for _, bad := range []string{`{"acls":[{"action":"accept"}]}`, `{"groups":{"group:x":["a@"]}}`, `[]`, `not json`} {
		if _, _, err := Render([]byte(base), inputs, []byte(bad)); !errors.Is(err, ErrFragment) {
			t.Fatalf("fragment %q accepted: %v", bad, err)
		}
	}
}

// grantEntries returns the canonical form of every rendered grant.
func grantEntries(t *testing.T, doc []byte) []string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range arr(m["grants"]) {
		out = append(out, canon(g))
	}
	return out
}

func TestRenderGrants(t *testing.T) {
	plain, plainSum, err := Render([]byte(base), inputs)
	if err != nil {
		t.Fatal(err)
	}
	with := func(grants ...Grant) Inputs {
		in := inputs
		in.Grants = grants
		return in
	}
	// No TailnetGrant: the render is byte-identical to the one before the kind existed.
	if out, _, _ := Render([]byte(base), with()); string(out) != string(plain) {
		t.Fatal("empty grant list changed the render")
	}

	db := Grant{Sources: []string{"group:ops", "alice@"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{5432, 22, 22}}
	host := Grant{Sources: []string{"bob@example.com"}, Dst: []string{"10.0.0.9/32", "10.0.0.5/32"}, Ports: []int32{443}}
	out, sum, err := Render([]byte(base), with(db, host))
	if err != nil {
		t.Fatal(err)
	}
	entries := grantEntries(t, out)
	for _, want := range []string{
		`{"dst":["tag:ingress-shop"],"ip":["tcp:22","tcp:5432"],"src":["alice@","group:ops"]}`,
		`{"dst":["10.0.0.5/32","10.0.0.9/32"],"ip":["tcp:443"],"src":["bob@example.com"]}`,
	} {
		if !contains(entries, want) {
			t.Fatalf("grant %s missing from %v", want, entries)
		}
	}
	if sum.Grants != plainSum.Grants+2 {
		t.Fatalf("grants counted %d, want %d", sum.Grants, plainSum.Grants+2)
	}

	// The render depends on neither the list order nor the order inside a grant.
	shuffled := Grant{Sources: []string{"alice@", "group:ops"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{22, 5432}}
	if again, _, _ := Render([]byte(base), with(host, shuffled)); string(again) != string(out) {
		t.Fatal("render depends on grant order")
	}

	// A grant equal to a base rule is not rendered a second time.
	const dupBase = `{"groups":{"group:ops":["ops@"]},"tagOwners":{"tag:app":["group:ops"]},
	  "grants":[{"src":["group:ops"],"dst":["tag:app"],"ip":["tcp:443"]}]}`
	dup, dupSum, err := Render([]byte(dupBase), Inputs{Grants: []Grant{{Sources: []string{"group:ops"}, Dst: []string{"tag:app"}, Ports: []int32{443}}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := grantEntries(t, dup); len(got) != 1 || dupSum.Grants != 0 {
		t.Fatalf("base rule duplicated: %v (%d generated)", got, dupSum.Grants)
	}

	// An undeclared group is dropped and reported; the user stays. A grant with no source left vanishes.
	ghost, ghostSum, err := Render([]byte(base), with(
		Grant{Sources: []string{"group:ghost", "alice@"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{22}},
		Grant{Sources: []string{"group:ghost"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{23}},
	))
	if err != nil {
		t.Fatal(err)
	}
	entries = grantEntries(t, ghost)
	if !contains(entries, `{"dst":["tag:ingress-shop"],"ip":["tcp:22"],"src":["alice@"]}`) || strings.Contains(string(ghost), "group:ghost") || strings.Contains(string(ghost), "tcp:23") {
		t.Fatalf("undeclared group not dropped: %v", entries)
	}
	if !contains(ghostSum.UnknownSources, "group:ghost") || ghostSum.Grants != plainSum.Grants+1 {
		t.Fatalf("unknown=%v grants=%d", ghostSum.UnknownSources, ghostSum.Grants)
	}

	// Two grants that differ only in an undeclared group are one grant after the drop.
	same, sameSum, err := Render([]byte(base), with(
		Grant{Sources: []string{"alice@"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{22}},
		Grant{Sources: []string{"alice@", "group:ghost"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{22}},
		Grant{Sources: []string{"alice@", "group:aaa-ghost"}, Dst: []string{"tag:ingress-shop"}, Ports: []int32{22}},
	))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range grantEntries(t, same) {
		if e == `{"dst":["tag:ingress-shop"],"ip":["tcp:22"],"src":["alice@"]}` {
			n++
		}
	}
	if n != 1 || sameSum.Grants != plainSum.Grants+1 {
		t.Fatalf("grant rendered %d times, %d generated (want %d)", n, sameSum.Grants, plainSum.Grants+1)
	}

	// A fragment never carries TailnetGrants unless the caller passes them; RenderFragment renders what it is given.
	if frag, _, _ := RenderFragment(spokeInputs); strings.Contains(string(frag), "alice@") {
		t.Fatal("fragment carries a grant nobody passed")
	}
}

func TestGrantDstTags(t *testing.T) {
	a := []byte(`{"tagOwners":{"tag:in-a":["x@"],"tag:eg-a":["x@"]},"grants":[
	  {"src":["group:ops"],"dst":["tag:in-a"],"ip":["tcp:443"]},
	  {"src":["tag:eg-a"],"dst":["10.0.0.1/32"],"ip":["tcp:5432"]}]}`)
	b := []byte(`{"grants":[{"src":["group:ops"],"dst":["tag:in-b","tag:in-a"],"ip":["tcp:22"]}]}`)
	got := GrantDstTags(a, []byte(`not json`), b)
	if strings.Join(got, ",") != "tag:in-a,tag:in-b" {
		t.Fatalf("GrantDstTags = %v", got)
	}
	if len(GrantDstTags()) != 0 {
		t.Fatal("no fragments must yield no tags")
	}
}

// Every added grant is recorded under what added it; a base grant is not, also where a CR implies
// the same rule. An origin follows its grant through a dropped source and goes with a grant that
// vanishes. Of two CRs with the same rule, the first to add it is the origin.
func TestRenderOrigins(t *testing.T) {
	const originBase = `{"groups":{"group:ops":["ops@"]},"tagOwners":{"tag:fabric":["group:ops"]},
	  "grants":[{"src":["group:ops"],"dst":["tag:ingress-base"],"ip":["tcp:443"]}]}`
	in := Inputs{
		TagOwners: []string{"group:ops"}, IngressSourceAllowlist: []string{"group:*", "*@"},
		Egresses: []Egress{{Namespace: "op", Name: "db", Tag: "tag:egress-db", Targets: []Target{{CIDR: "10.0.0.5/32", Port: 5432}}}},
		Ingresses: []Ingress{
			{Namespace: "apps", Name: "base-twin", Tag: "tag:ingress-base", AllowFrom: []string{"group:ops"}, Ports: []int32{443}},
			{Namespace: "apps", Name: "wiki", Tag: "tag:ingress-wiki", AllowFrom: []string{"group:ops"}, Ports: []int32{443}},
		},
		Grants: []Grant{
			{Name: "zz-twin", Sources: []string{"group:ops"}, Dst: []string{"tag:ingress-wiki"}, Ports: []int32{443}}, // equals the ingress's rule
			{Name: "short", Sources: []string{"group:ghost", "ada@"}, Dst: []string{"tag:ingress-wiki"}, Ports: []int32{22}},
			{Name: "gone", Sources: []string{"group:ghost"}, Dst: []string{"tag:ingress-wiki"}, Ports: []int32{23}},
			{Name: "b-equal", Sources: []string{"ada@"}, Dst: []string{"tag:ingress-wiki"}, Ports: []int32{80}},
			{Name: "a-equal", Sources: []string{"ada@"}, Dst: []string{"tag:ingress-wiki"}, Ports: []int32{80}},
		},
	}
	frag := []byte(`{"grants":[{"src":["group:ops"],"dst":["tag:spoke-api"],"ip":["tcp:8080"]},
	  {"src":["group:ops"],"dst":["tag:ingress-wiki"],"ip":["tcp:443"]}]}`)
	out, record, _, err := RenderOrigins([]byte(originBase), in, []Fragment{{Name: "kc", Doc: frag}})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, _ := Render([]byte(originBase), in, frag)
	if string(out) != string(plain) {
		t.Fatal("RenderOrigins renders other than Render")
	}
	var got []string
	for _, r := range record {
		got = append(got, strings.Join(r.Dst, ",")+" "+strings.Join(r.IP, ",")+" "+strings.Join(r.Src, ",")+" <- "+r.Kind+" "+r.Namespace+"/"+r.Name)
	}
	want := []string{
		"10.0.0.5/32 tcp:5432 tag:egress-db <- TailnetEgress op/db",
		"tag:ingress-wiki tcp:443 group:ops <- TailnetIngress apps/wiki",
		"tag:ingress-wiki tcp:22 ada@ <- TailnetGrant /short",
		"tag:ingress-wiki tcp:80 ada@ <- TailnetGrant /a-equal",
		"tag:spoke-api tcp:8080 group:ops <- Spoke /kc",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("record:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Every recorded grant is in the render, and every rendered grant but the base one is recorded.
	rendered := grantEntries(t, out)
	if len(rendered) != len(record)+1 {
		t.Errorf("%d rendered grants, %d recorded", len(rendered), len(record))
	}
	for _, r := range record {
		g, _ := json.Marshal(map[string][]string{"dst": r.Dst, "ip": r.IP, "src": r.Src})
		if !contains(rendered, string(g)) {
			t.Errorf("recorded grant %s not rendered", g)
		}
	}
}

// The rule: bound to nodes, the render carries the base's autoApprovers and nothing else — no
// generated entry, none of a fragment. Tags and grants are rendered as without the binding.
func TestRenderNodeBinding(t *testing.T) {
	frag, _, err := RenderFragment(spokeInputs)
	if err != nil {
		t.Fatal(err)
	}
	in := inputs
	in.Gateways = []Gateway{{Tags: []string{"tag:fabric"}, Routes: []string{"192.168.50.0/24"}}}
	in.Sites = []Site{{Prefixes: []string{"10.1.1.0/24"}, Approvers: []string{"tag:fabric"}}}
	byTag, tagSum, err := Render([]byte(base), in, frag)
	if err != nil {
		t.Fatal(err)
	}
	in.NodeBinding = true
	out, sum, err := Render([]byte(base), in, frag)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Approvers(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || strings.Join(got["10.0.0.0/24"], ",") != "tag:fabric" || strings.Join(got["10.0.10.20/32"], ",") != "tag:other" {
		t.Fatalf("autoApprovers must be the base's: %v", got)
	}
	if sum.Routes != 0 || sum.Tags != tagSum.Tags || sum.Grants != tagSum.Grants || tagSum.Routes == 0 {
		t.Fatalf("summary bound = %+v, by tag = %+v", sum, tagSum)
	}
	if all, _ := Approvers(byTag); len(all) <= 2 {
		t.Fatalf("the render by tag lost its approvers: %v", all)
	}
	// A base without autoApprovers gets none.
	bare := `{"tagOwners":{"tag:fabric":["group:operator"]},"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	if out, _, err = Render([]byte(bare), in, frag); err != nil || strings.Contains(string(out), "autoApprovers") {
		t.Fatalf("autoApprovers rendered into a base without them: %v\n%s", err, out)
	}
}

// The rule: routers is part of a fragment (so it is validated, hashed and approved with it) but
// never part of the policy.
func TestFragmentRouters(t *testing.T) {
	frag := WithRouters([]byte(spokeFixture), `["12", "7"]`)
	if got := Routers(frag); len(got) != 2 || got[0] != "12" || got[1] != "7" {
		t.Fatalf("routers = %v", got)
	}
	if err := ValidateFragment(frag, spokeRules()); err != nil {
		t.Fatalf("fragment with routers rejected: %v", err)
	}
	plain, _ := Normalize([]byte(spokeFixture))
	with, _ := Normalize(frag)
	if Hash(plain) == Hash(with) {
		t.Fatal("routers must be part of the fragment hash")
	}
	if Routers([]byte(spokeFixture)) != nil {
		t.Fatal("a fragment without the key has no routers")
	}
	hubBase := `{"groups":{"group:operator":["a@"]},"tagOwners":{"tag:fabric":["group:operator"]},"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`
	out, _, err := Render([]byte(hubBase), Inputs{}, frag)
	if err != nil || strings.Contains(string(out), "routers") {
		t.Fatalf("routers reached the policy: %v\n%s", err, out)
	}
	many := make([]string, MaxRouters+1)
	for i := range many {
		many[i] = "1"
	}
	list, _ := json.Marshal(many)
	for name, routers := range map[string]string{
		"not a list": `"12"`, "not JSON": `[12`, "a number": `[12]`, "a name": `["gateway-1"]`, "empty": `[""]`, "too many": string(list),
	} {
		if err := ValidateFragment(WithRouters([]byte(spokeFixture), routers), spokeRules()); !errors.Is(err, ErrFragment) || !strings.Contains(err.Error(), "routers") {
			t.Errorf("%s: routers %s accepted or wrong error: %v", name, routers, err)
		}
	}
}
