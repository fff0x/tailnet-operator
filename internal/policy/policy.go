// Package policy renders the control-server policy the operator owns: a human-written HuJSON base
// plus what the CRs imply. Everything generated is additive — base entries are never changed or
// removed, a base tagOwners key always wins — so a bug here can at worst over-grant, never lock the
// humans out. The base is parsed generically (map[string]any); blocks the operator does not know
// (ssh, tests, nodeAttrs, randomizeClientPort, …) pass through untouched.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/tailscale/hujson"
)

var (
	// ErrBaseInvalid: the base document is not HuJSON or not an object.
	ErrBaseInvalid = errors.New("base policy invalid")
	// ErrEmpty: the base has no tagOwners or neither acls nor grants — applying it would lock
	// everyone out, so the operator refuses to render.
	ErrEmpty = errors.New("base policy empty: needs tagOwners and at least one acl or grant")
	// ErrFragment: a spoke fragment is not an object, or carries a key other than tagOwners,
	// autoApprovers or grants (a spoke may only add those, never acls/groups/tests/ssh).
	ErrFragment = errors.New("policy fragment invalid")
)

// Target is one egress destination the tag may reach.
type Target struct {
	CIDR string // host route, e.g. 10.0.10.20/32
	Port int32
}

// Egress is one TailnetEgress as seen by the policy: its tag and TCP targets.
type Egress struct {
	Namespace, Name string // origin of the egress's grants
	Tag             string
	Targets         []Target
}

// Ingress is one TailnetIngress: its tag, who may reach it and the ports it listens on.
type Ingress struct {
	Namespace, Name string // origin of the ingress's grant
	Tag             string
	AllowFrom       []string
	Ports           []int32
	L4              bool // at least one expose forwards raw TCP
}

// Gateway is one TailnetGateway as seen by the policy: the tags its node carries and the canonical
// routes it advertises (gateway.PlanRoutes output). Its node may auto-approve exactly those.
type Gateway struct {
	Tags   []string
	Routes []string
}

// Site is one unblocked TailnetSite: its prefixes and the tags allowed to advertise them. Only
// autoApprovers are rendered — who may reach a site is a grant in the base policy or a TailnetGrant.
type Site struct {
	Prefixes  []string
	Approvers []string
	// Routers are the Headscale node IDs the site names as its routers. The render does not use
	// them; a hub tells these routers the prefixes above.
	Routers []string
	// Within are the networks whose egress targets are host routes of the site. The render does
	// not use them; the route approval withdraws a host route inside them that lost its target.
	Within []string
}

// Grant is one TailnetGrant the controller found valid and unexpired: who may reach a tag or
// prefixes on which TCP ports. The destination is not checked here: the controller admits only
// declared ingress tags and prefixes inside unblocked sites.
type Grant struct {
	Name    string // origin of the rendered grant
	Sources []string
	Dst     []string
	Ports   []int32
}

// Origin names what added a grant to the rendered policy: a TailnetEgress, TailnetIngress or
// TailnetGrant (Kind, Namespace, Name) or a spoke fragment (Kind Spoke, Name of the spoke or of
// the fragment ConfigMap).
type Origin struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Origin kinds.
const (
	OriginEgress  = "TailnetEgress"
	OriginIngress = "TailnetIngress"
	OriginGrant   = "TailnetGrant"
	OriginSpoke   = "Spoke"
)

// GrantOrigin is one rendered grant as written (src, dst, ip) with its origin. A grant of the base
// has none: the base is the admin's word, also where a CR implies the same grant.
type GrantOrigin struct {
	Src []string `json:"src"`
	Dst []string `json:"dst"`
	IP  []string `json:"ip"`
	Origin
}

// Fragment is one spoke fragment and the name its grants are recorded under.
type Fragment struct {
	Name string
	Doc  []byte
}

// Inputs is everything Render needs besides the base document.
type Inputs struct {
	TagOwners              []string
	RouteApprovers         []string
	IngressSourceAllowlist []string
	// IngressSourceAllowlistL4, when not empty, replaces IngressSourceAllowlist for an Ingress
	// with L4 set (the selection of tnv1.PolicySpec.IngressSources).
	IngressSourceAllowlistL4 []string
	Egresses                 []Egress
	Ingresses                []Ingress
	Gateways                 []Gateway
	Sites                    []Site
	Grants                   []Grant
	// Unplanned are the Headscale node IDs of gateways left out of Gateways because their routes
	// do not plan. The render does not use them; the route approval withdraws nothing from them.
	Unplanned []string
	// NodeBinding leaves autoApprovers to the base: neither generated entries nor a fragment's
	// are rendered, because the operator approves routes on known router nodes itself.
	NodeBinding bool
}

// Summary counts what was added (including spoke fragment contributions), how many fragments were
// merged, and which ingress tags were denied a grant.
type Summary struct {
	Tags, Grants, Routes int
	Fragments            int
	Denied               []string
	// Undeclared tag: and group: sources that were dropped from generated/fragment grants (no
	// tagOwner or groups entry after the merge). Base grants are never touched. See dropUnknownSources.
	UnknownSources []string
}

// Allowed reports whether src matches one of the glob patterns (path.Match syntax, e.g. "group:*").
// An empty allowlist allows nothing.
func Allowed(src string, allowlist []string) bool {
	for _, p := range allowlist {
		if ok, _ := path.Match(p, src); ok {
			return true
		}
	}
	return false
}

// Render returns the base with the generated tagOwners, autoApprovers.routes and grants appended
// (egress targets, ingresses and gateway routes), then any spoke fragments merged last (base and
// this cluster's own entries always win), as indented JSON (comments of the base are not carried
// over; they live in Git).
func Render(base []byte, in Inputs, fragments ...[]byte) ([]byte, Summary, error) {
	frags := make([]Fragment, len(fragments))
	for i, f := range fragments {
		frags[i] = Fragment{Doc: f}
	}
	out, _, sum, err := RenderOrigins(base, in, frags)
	return out, sum, err
}

// RenderOrigins renders as Render does and also returns the origin of every grant it added, in the
// order of the rendered grants. ponytail: an origin repeats its grant's src, dst and ip, so the
// record is about as large as the generated grants (a ConfigMap holds 1 MiB); keying by a grant
// hash would halve it.
func RenderOrigins(base []byte, in Inputs, fragments []Fragment) ([]byte, []GrantOrigin, Summary, error) {
	var sum Summary
	doc, err := parse(base)
	if err != nil {
		return nil, nil, sum, err
	}
	if _, ok := doc["tagOwners"].(map[string]any); !ok || (len(arr(doc["acls"])) == 0 && len(arr(doc["grants"])) == 0) {
		return nil, nil, sum, ErrEmpty
	}
	baseGrants := map[string]bool{}
	for _, g := range arr(doc["grants"]) {
		baseGrants[canon(g)] = true
	}
	origins := map[string]Origin{}
	generate(doc, in, &sum, origins)
	for _, f := range fragments {
		if err := mergeFragment(doc, f.Doc, in.NodeBinding, &sum, origins, Origin{Kind: OriginSpoke, Name: f.Name}); err != nil {
			return nil, nil, sum, err
		}
	}
	dropUnknownSources(doc, baseGrants, &sum, origins)
	out, sum, err := marshal(doc, sum)
	if err != nil {
		return nil, nil, sum, err
	}
	record := []GrantOrigin{}
	for _, g := range arr(doc["grants"]) {
		if o, ok := origins[canon(g)]; ok {
			gm, _ := g.(map[string]any)
			record = append(record, GrantOrigin{Src: strs(gm["src"]), Dst: strs(gm["dst"]), IP: strs(gm["ip"]), Origin: o})
		}
	}
	return out, record, sum, nil
}

// RenderFragment returns only what this Tailnet's CRs imply (tagOwners, autoApprovers.routes,
// grants), with no base and no emptiness check, so a hub operator can merge it via Render's
// fragments. This is what mode Export publishes for review.
func RenderFragment(in Inputs) ([]byte, Summary, error) {
	var sum Summary
	doc := map[string]any{
		"tagOwners":     map[string]any{},
		"autoApprovers": map[string]any{"routes": map[string]any{}},
		"grants":        []any{},
	}
	generate(doc, in, &sum, nil)
	return marshal(doc, sum)
}

func marshal(doc map[string]any, sum Summary) ([]byte, Summary, error) {
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, sum, err
	}
	return append(out, '\n'), sum, nil
}

// generate appends the tagOwners, autoApprovers.routes and grants implied by in to doc, in place.
// It relies only on doc being a map; missing tagOwners/autoApprovers/grants are created. A grant it
// adds is recorded in origins, when that is not nil.
func generate(doc map[string]any, in Inputs, sum *Summary, origins map[string]Origin) {
	owners := ensureMap(doc, "tagOwners")

	// tagOwners: declare every CR tag the base does not already own.
	tags := make([]string, 0, len(in.Egresses)+len(in.Ingresses))
	for _, g := range in.Gateways {
		tags = append(tags, g.Tags...)
	}
	for _, e := range in.Egresses {
		tags = append(tags, e.Tag)
	}
	for _, i := range in.Ingresses {
		tags = append(tags, i.Tag)
	}
	sort.Strings(tags)
	tags = dedupe(tags)
	for _, t := range tags {
		if _, exists := owners[t]; !exists {
			owners[t] = toAny(in.TagOwners)
			sum.Tags++
		}
	}

	// autoApprovers.routes: every egress target /32 may be auto-approved on the routers. With
	// NodeBinding nothing is written; the entries are collected in a map that is thrown away.
	routes := map[string]any{}
	if !in.NodeBinding {
		routes = ensureMap(ensureMap(doc, "autoApprovers"), "routes")
	}
	countRoutes := sum.Routes
	for _, e := range in.Egresses {
		for _, t := range e.Targets {
			cur := strs(routes[t.CIDR])
			merged, added := union(cur, in.RouteApprovers)
			if added {
				routes[t.CIDR] = toAny(merged)
				sum.Routes++
			}
		}
	}

	// A gateway's own tags may approve exactly the routes it advertises (site LAN, tailnet LB
	// CIDR, egress host routes). Merged like the egress entries: base approvers stay.
	for _, g := range in.Gateways {
		gatewayTags := dedupe(g.Tags) // sorted: spec.tags is a set, the render must not depend on its order
		for _, cidr := range g.Routes {
			merged, added := union(strs(routes[cidr]), gatewayTags)
			if added {
				routes[cidr] = toAny(merged)
				sum.Routes++
			}
		}
	}

	// Site prefixes may be auto-approved on the routers that carry the site's advertiser tags.
	for _, s := range in.Sites {
		approvers := dedupe(s.Approvers)
		for _, cidr := range s.Prefixes {
			merged, added := union(strs(routes[cidr]), approvers)
			if added {
				routes[cidr] = toAny(merged)
				sum.Routes++
			}
		}
	}

	if in.NodeBinding {
		sum.Routes = countRoutes
	}

	// grants: one per (egress, port), one per ingress and one per TailnetGrant; identical rules are
	// not duplicated.
	grants := arr(doc["grants"])
	seen := map[string]bool{}
	for _, g := range grants {
		seen[canon(g)] = true
	}
	add := func(g map[string]any, o Origin) {
		if k := canon(g); !seen[k] {
			seen[k] = true
			grants = append(grants, g)
			sum.Grants++
			if origins != nil {
				origins[k] = o
			}
		}
	}
	for _, e := range in.Egresses {
		byPort := map[int32][]string{}
		for _, t := range e.Targets {
			byPort[t.Port] = append(byPort[t.Port], t.CIDR)
		}
		ports := make([]int, 0, len(byPort))
		for p := range byPort {
			ports = append(ports, int(p))
		}
		sort.Ints(ports)
		for _, p := range ports {
			dst := dedupe(byPort[int32(p)])
			add(map[string]any{"src": []any{e.Tag}, "dst": toAny(dst), "ip": []any{fmt.Sprintf("tcp:%d", p)}},
				Origin{Kind: OriginEgress, Namespace: e.Namespace, Name: e.Name})
		}
	}
	for _, i := range in.Ingresses {
		if len(i.AllowFrom) == 0 || len(i.Ports) == 0 {
			continue
		}
		allowlist := in.IngressSourceAllowlist
		if i.L4 && len(in.IngressSourceAllowlistL4) > 0 {
			allowlist = in.IngressSourceAllowlistL4
		}
		denied := false
		for _, s := range i.AllowFrom {
			if !Allowed(s, allowlist) {
				denied = true
				break
			}
		}
		if denied {
			sum.Denied = append(sum.Denied, i.Tag)
			continue
		}
		add(map[string]any{"src": toAny(dedupe(i.AllowFrom)), "dst": []any{i.Tag}, "ip": tcpPorts(i.Ports)},
			Origin{Kind: OriginIngress, Namespace: i.Namespace, Name: i.Name})
	}
	// TailnetGrants, one entry each. Sorted by content and then name, so neither the render nor the
	// origin of two equal grants depends on list order.
	type named struct {
		rule map[string]any
		name string
	}
	extra := make([]named, 0, len(in.Grants))
	for _, g := range in.Grants {
		if len(g.Sources) == 0 || len(g.Dst) == 0 || len(g.Ports) == 0 {
			continue
		}
		extra = append(extra, named{map[string]any{"src": toAny(dedupe(g.Sources)), "dst": toAny(dedupe(g.Dst)), "ip": tcpPorts(g.Ports)}, g.Name})
	}
	sort.Slice(extra, func(a, b int) bool {
		if ca, cb := canon(extra[a].rule), canon(extra[b].rule); ca != cb {
			return ca < cb
		}
		return extra[a].name < extra[b].name
	})
	for _, g := range extra {
		add(g.rule, Origin{Kind: OriginGrant, Name: g.name})
	}
	doc["grants"] = grants
}

// tcpPorts returns the sorted, de-duplicated "tcp:<port>" entries of a grant.
func tcpPorts(ports []int32) []any {
	sorted := make([]int, 0, len(ports))
	for _, p := range ports {
		sorted = append(sorted, int(p))
	}
	sort.Ints(sorted)
	ip := make([]any, 0, len(sorted))
	for _, p := range dedupeInts(sorted) {
		ip = append(ip, fmt.Sprintf("tcp:%d", p))
	}
	return ip
}

// GrantDstTags returns the sorted tags that the fragments' grants name as dst. A validated fragment
// may grant only to its own tags (ValidateFragment), so each one is an ingress tag that fragment
// declares. A fragment that does not parse contributes nothing; Render reports it.
func GrantDstTags(fragments ...[]byte) []string {
	var tags []string
	for _, f := range fragments {
		m, err := parse(f)
		if err != nil {
			continue
		}
		for _, g := range arr(m["grants"]) {
			gm, _ := g.(map[string]any)
			for _, d := range strs(gm["dst"]) {
				if strings.HasPrefix(d, "tag:") {
					tags = append(tags, d)
				}
			}
		}
	}
	return dedupe(tags)
}

// dropUnknownSources removes a tag: source that no tagOwner declares and a group: source that the
// base groups do not declare (after generate and every fragment merged) from each generated/fragment
// grant, so one undeclared source — a typo, an egress tag not created yet, a group nobody added —
// can no longer make Headscale reject the whole policy (observed 2026-11-18: HTTP 500, live policy
// frozen). Base grants (keyed before generate) are never touched: the base is the admin's word. A
// grant left with no source disappears, as does one that now equals another grant. Unknown sources are reported so the owning ingress can show
// SourceTagUnknown or SourceGroupUnknown. Users are not checked: Headscale accepts unknown users.
// An origin follows its grant to the shortened source list and goes with a grant that vanishes.
func dropUnknownSources(doc map[string]any, baseGrants map[string]bool, sum *Summary, origins map[string]Origin) {
	owners := ensureMap(doc, "tagOwners")
	groups, _ := doc["groups"].(map[string]any) // read only: a missing key must stay missing
	grants := arr(doc["grants"])
	out := grants[:0]
	unknown := map[string]bool{}
	seen := map[string]bool{}
	for _, g := range grants {
		gm, ok := g.(map[string]any)
		if baseGrants[canon(g)] || !ok {
			seen[canon(g)] = true
			out = append(out, g)
			continue
		}
		key := canon(g)
		o, recorded := origins[key]
		delete(origins, key)
		src := strs(gm["src"])
		kept := make([]string, 0, len(src))
		for _, s := range src {
			declared := true
			switch {
			case strings.HasPrefix(s, "tag:"):
				_, declared = owners[s]
			case strings.HasPrefix(s, "group:"):
				_, declared = groups[s]
			}
			if !declared {
				unknown[s] = true
				continue
			}
			kept = append(kept, s)
		}
		if len(kept) == 0 {
			sum.Grants-- // the grant had only undeclared sources; it vanishes
			continue
		}
		if len(kept) != len(src) {
			gm["src"] = toAny(kept)
		}
		// Without the dropped source the grant can equal one that is already there.
		k := canon(gm)
		if seen[k] {
			sum.Grants--
			continue
		}
		seen[k] = true
		if recorded {
			origins[k] = o
		}
		out = append(out, gm)
	}
	doc["grants"] = out
	for s := range unknown {
		sum.UnknownSources = append(sum.UnknownSources, s)
	}
	sort.Strings(sum.UnknownSources)
}

// mergeFragment merges a spoke fragment into doc using the same additive rules as generate: unknown
// tagOwners are added, autoApprovers.routes are unioned (not with nodeBinding), grants are appended
// with canon de-dupe. The key routers is never merged: it names nodes, not policy. It rejects any
// other top-level key beyond tagOwners/autoApprovers/grants (ErrFragment), so a spoke cannot slip
// in acls, groups, tests or ssh through the hub.
func mergeFragment(doc map[string]any, frag []byte, nodeBinding bool, sum *Summary, origins map[string]Origin, o Origin) error {
	m, err := parse(frag)
	if err != nil {
		return fmt.Errorf("%w: not valid policy HuJSON", ErrFragment)
	}
	for k := range m {
		switch k {
		case "tagOwners", "autoApprovers", "grants", routersKey:
		default:
			return fmt.Errorf("%w: unexpected key %q", ErrFragment, k)
		}
	}
	sum.Fragments++
	owners := ensureMap(doc, "tagOwners")
	if fo, ok := m["tagOwners"].(map[string]any); ok {
		for _, t := range sortedKeys(fo) {
			if _, exists := owners[t]; !exists {
				owners[t] = fo[t]
				sum.Tags++
			}
		}
	}
	if fa, ok := m["autoApprovers"].(map[string]any); ok && !nodeBinding {
		if fr, ok := fa["routes"].(map[string]any); ok {
			routes := ensureMap(ensureMap(doc, "autoApprovers"), "routes")
			for _, cidr := range sortedKeys(fr) {
				if merged, added := union(strs(routes[cidr]), strs(fr[cidr])); added {
					routes[cidr] = toAny(merged)
					sum.Routes++
				}
			}
		}
	}
	grants := arr(doc["grants"])
	seen := map[string]bool{}
	for _, g := range grants {
		seen[canon(g)] = true
	}
	for _, g := range arr(m["grants"]) {
		if k := canon(g); !seen[k] {
			seen[k] = true
			grants = append(grants, g)
			sum.Grants++
			origins[k] = o
		}
	}
	doc["grants"] = grants
	return nil
}

// Normalize returns the canonical compact JSON of a HuJSON document, so a policy read back from the
// server compares equal to the one rendered regardless of whitespace, comments or key order.
func Normalize(doc []byte) (string, error) {
	m, err := parse(doc)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Hash is the sha256 hex of a canonical document.
func Hash(canonical string) string {
	h := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(h[:])
}

// routersKey is the fragment key that lists the Headscale node IDs of a spoke's routers.
const routersKey = "routers"

// MaxRouters is the most node IDs a fragment may list under routers.
const MaxRouters = 64

// Routers returns the node IDs a fragment lists under routers; nil without the key.
func Routers(fragment []byte) []string {
	m, err := parse(fragment)
	if err != nil {
		return nil
	}
	return strs(m[routersKey])
}

// WithRouters returns fragment with its routers key set to the JSON document routers (a spoke
// publishes the list next to the fragment). Whatever does not parse is carried as it is, so that
// ValidateFragment names it.
func WithRouters(fragment []byte, routers string) []byte {
	m, err := parse(fragment)
	if err != nil {
		return fragment
	}
	var v any = routers
	_ = json.Unmarshal([]byte(routers), &v)
	m[routersKey] = v
	out, err := json.Marshal(m)
	if err != nil {
		return fragment
	}
	return out
}

// Approvers returns autoApprovers.routes of a policy document: prefix → aliases allowed to
// advertise it. Missing block → empty map.
func Approvers(doc []byte) (map[string][]string, error) {
	m, err := parse(doc)
	if err != nil {
		return nil, err
	}
	aa, _ := m["autoApprovers"].(map[string]any)
	routes, _ := aa["routes"].(map[string]any)
	out := make(map[string][]string, len(routes))
	for cidr, v := range routes {
		out[cidr] = strs(v)
	}
	return out, nil
}

func parse(doc []byte) (map[string]any, error) {
	std, err := hujson.Standardize(doc)
	if err != nil {
		// HuJSON parser errors can quote entire input literals, including credentials.
		return nil, fmt.Errorf("%w: invalid HuJSON syntax", ErrBaseInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(std))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, fmt.Errorf("%w: not a JSON object", ErrBaseInvalid)
	}
	return m, nil
}

func arr(v any) []any { a, _ := v.([]any); return a }

// ensureMap returns m[key] as a map, creating it if missing or not a map.
func ensureMap(m map[string]any, key string) map[string]any {
	if inner, ok := m[key].(map[string]any); ok {
		return inner
	}
	inner := map[string]any{}
	m[key] = inner
	return inner
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func strs(v any) []string {
	var out []string
	for _, x := range arr(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func union(cur, add []string) ([]string, bool) {
	have := map[string]bool{}
	for _, s := range cur {
		have[s] = true
	}
	added := false
	for _, s := range add {
		if !have[s] {
			cur = append(cur, s)
			have[s] = true
			added = true
		}
	}
	return cur, added
}

func dedupe(ss []string) []string {
	out, _ := union(nil, ss)
	sort.Strings(out)
	return out
}

func dedupeInts(is []int) []int {
	var out []int
	for i, v := range is {
		if i == 0 || v != is[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// canon is the compact JSON of a grant, the identity used for de-duplication.
func canon(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
