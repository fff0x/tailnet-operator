package console

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// target is one destination as written in the rule, with the name of a known ingress or site.
// A masked target stands for a user destination and is prose, not a policy value. Title and
// Address are the primary destination and any additional hostnames in the simple view.
// Net is the network the destination stands for, so an address search finds it; Any marks the
// destination "*", which covers every address. Tags, ingresses and autogroups have neither.
type target struct {
	Value, Name             string
	Masked                  bool
	Title, Address, Context string
	Net                     netip.Prefix
	Any                     bool
}

// source names what added a rule: Kind selects the badge, Detail is the simple view's addition
// (the application), Ref the advanced view's (the object). Name is the spoke of a spoke's rule;
// it stands in the badge.
type source struct {
	Kind, Label, Detail, Ref, Name string
}

type accessRow struct {
	Targets []target
	Ports   []string
	Via     []string // what in src matched: "you", a group, autogroup:member or *
	Source  source
	Expires detailed
}

// A destination has a union of ports, but no single source or expiry. Those belong to
// the individual rules, even when two rules grant exactly the same port.
type simpleRow struct {
	Target target
	Ports  []string
	Rules  []accessRow
}

type accessSection struct {
	Tailnet  string
	Problem  bool // the operator could not provide users or policy
	Unknown  bool // no Headscale user has this sign-in's provider identifier
	Personal []accessRow
	Everyone []accessRow
	Simple   []simpleRow
	Shared   []simpleRow // everyone results, only projected for an active simple search
}

type liveRule struct {
	src, dst, ports []string
	grant           bool
}

// tailnetObjects are the Kubernetes objects of one Tailnet that name targets and console grants.
type tailnetObjects struct {
	ingresses []tnv1.TailnetIngress
	sites     []tnv1.TailnetSite
	grants    []tnv1.TailnetGrant
}

// resolveUser applies Headscale's rule (hscontrol/policy/v2 Username.resolveUser at v0.29.7): one
// trailing "@" is dropped, a provider identifier equal to the rest wins at once, otherwise exactly
// one user whose e-mail or name equals it. Two such users, an empty rest or empty fields name
// nobody (nil).
func resolveUser(ref string, users []headscale.User) *headscale.User {
	want := strings.TrimSuffix(ref, "@")
	if want == "" {
		return nil
	}
	var found *headscale.User
	matches := 0
	for i := range users {
		u := &users[i]
		if u.ProviderID == want {
			return u
		}
		if u.Email == want || u.Name == want {
			found = u
			matches++
		}
	}
	if matches != 1 {
		return nil
	}
	return found
}

// providerID builds the identifier exactly as Headscale does (hscontrol/types at v0.29.7,
// OIDCClaims.Identifier and CleanIdentifier): issuer and subject joined by one "/", empty path
// segments dropped, the scheme lowered and the URL encoded again, so "auth0|x" becomes "auth0%7Cx".
// Unlike Headscale, an empty issuer or subject gives "", which names nobody.
func providerID(issuer, subject string) string {
	if issuer == "" || subject == "" {
		return ""
	}
	segments := func(p string) string {
		parts := strings.FieldsFunc(p, func(c rune) bool { return c == '/' })
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), "/")
	}
	id := strings.TrimSpace(strings.TrimSuffix(issuer, "/") + "/" + strings.TrimPrefix(subject, "/"))
	u, err := url.Parse(id)
	if err != nil || u.Scheme == "" {
		return segments(id)
	}
	if u.Path = segments(u.Path); u.Path != "" {
		u.Path = "/" + u.Path
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return u.String()
}

// parseLive reads the host aliases, the grants and the accepting ACLs of a live policy. Grants
// without "ip" (app capabilities only) grant no network access and are skipped; "via" and SSH
// rules are not shown. An ACL gives one rule per distinct port set, with exactly the destinations
// that carry it.
func parseLive(doc string) (map[string][]string, map[string]string, []liveRule, error) {
	if strings.TrimSpace(doc) == "" {
		return nil, nil, nil, nil
	}
	canonical, err := policy.Normalize([]byte(doc))
	if err != nil {
		return nil, nil, nil, err
	}
	var p struct {
		Groups map[string][]string `json:"groups"`
		Hosts  map[string]string   `json:"hosts"`
		Grants []struct {
			Src []string `json:"src"`
			Dst []string `json:"dst"`
			IP  []string `json:"ip"`
		} `json:"grants"`
		ACLs []struct {
			Action string   `json:"action"`
			Proto  string   `json:"proto"`
			Src    []string `json:"src"`
			Dst    []string `json:"dst"`
		} `json:"acls"`
	}
	if err := json.Unmarshal([]byte(canonical), &p); err != nil {
		return nil, nil, nil, err
	}
	var rules []liveRule
	for _, g := range p.Grants {
		if len(g.IP) > 0 {
			rules = append(rules, liveRule{src: g.Src, dst: g.Dst, ports: g.IP, grant: true})
		}
	}
	for _, a := range p.ACLs {
		if a.Action != "accept" {
			continue
		}
		var hosts []string
		ports := map[string][]string{}
		for _, d := range a.Dst {
			// An ACL destination is host:ports; the host itself may contain ":" (tag:x, IPv6).
			i := strings.LastIndex(d, ":")
			host, list := d, "*"
			if i > 0 {
				host, list = d[:i], d[i+1:]
			}
			if _, ok := ports[host]; !ok {
				hosts = append(hosts, host)
			}
			for _, p := range strings.Split(list, ",") {
				if a.Proto != "" {
					p = a.Proto + ":" + p
				}
				if !slices.Contains(ports[host], p) {
					ports[host] = append(ports[host], p)
				}
			}
		}
		first := len(rules)
		for _, h := range hosts {
			i := slices.IndexFunc(rules[first:], func(r liveRule) bool { return sameSet(r.ports, ports[h]) })
			if i < 0 {
				rules = append(rules, liveRule{src: a.Src, ports: ports[h]})
				i = len(rules) - 1 - first
			}
			rules[first+i].dst = append(rules[first+i].dst, h)
		}
	}
	return p.Groups, p.Hosts, rules, nil
}

// networkOf reads a policy value as a network: a prefix, or a single address as a /32 or /128.
// Anything else has no network and stays searchable as text.
func networkOf(v string) netip.Prefix {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked()
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	return netip.Prefix{}
}

// evaluate sorts the live rules of one Tailnet into the two lists of "My access". person is the
// provider identifier to look at, other says it is somebody else's, which only changes the words:
//  1. The person is the Headscale user with that providerId, the one Headscale builds from the
//     issuer and the subject of a sign-in (providerID). Without one, both lists stay empty.
//  2. A reference means the person when, without one trailing "@", it equals the user's
//     providerId, e-mail or name. A providerId match counts at once. A reference that matches
//     more than one user by e-mail or name means nobody. Empty fields never match (resolveUser).
//  3. The person's policy groups are the groups that list such a reference.
//  4. All grants and all accepting ACLs of the live policy count.
//  5. Personal: src names the person or one of their groups. For everyone: src names
//     autogroup:member or * and the rule is not personal.
//  6. Tags, hosts, addresses, autogroup:tagged and autogroup:danger-all mean devices, not people.
//
// The source follows the operator's record (data.Origins): a recorded grant has its recorded
// source, every other rule, grant or ACL, comes from the base policy. Without a record the source
// is unknown.
func evaluate(sec *accessSection, data tailnetData, person string, other bool, objs tailnetObjects, now time.Time) error {
	groups, hosts, rules, err := parseLive(data.Policy)
	if err != nil {
		// A parser error may quote the policy, and the policy names people.
		return errors.New("live policy unreadable")
	}
	var me *headscale.User
	for i := range data.Users {
		if person != "" && data.Users[i].ProviderID == person {
			me = &data.Users[i]
			break
		}
	}
	if me == nil {
		sec.Unknown = true
		return nil
	}
	isMe := func(ref string) bool { return resolveUser(ref, data.Users) == me }
	mine := map[string]bool{}
	for name, members := range groups {
		if slices.ContainsFunc(members, isMe) {
			mine[name] = true
		}
	}
	self := "you"
	if other {
		self = "this person"
	}
	for _, r := range rules {
		var personal, everyone []string
		for _, s := range r.src {
			switch {
			case strings.Contains(s, "@") && isMe(s):
				if !slices.Contains(personal, self) {
					personal = append(personal, self)
				}
			case mine[s]:
				personal = append(personal, s)
			case s == "autogroup:member" || s == "*":
				everyone = append(everyone, s)
			}
		}
		if len(personal) == 0 && len(everyone) == 0 {
			continue
		}
		row := accessRow{Ports: r.ports}
		for _, d := range r.dst {
			row.Targets = append(row.Targets, describe(d, isMe, objs, hosts, other))
		}
		row.Source, row.Expires = sourceOf(r, data.Origins, objs, now)
		if len(personal) > 0 {
			row.Via = personal
			sec.Personal = append(sec.Personal, row)
		} else {
			row.Via = everyone
			sec.Everyone = append(sec.Everyone, row)
		}
	}
	return nil
}

// sourceOf applies the source rule of evaluate; a console grant is a TailnetGrant with the
// console's label, and a recorded TailnetGrant gives the rule its expiry.
func sourceOf(r liveRule, origins map[string]policy.Origin, objs tailnetObjects, now time.Time) (source, detailed) {
	if origins == nil {
		return source{Kind: "unknown", Label: "unknown"}, detailed{}
	}
	o, ok := origins[grantKey(r.src, r.dst, r.ports)]
	if !r.grant || !ok {
		return source{Kind: "base", Label: "Base policy"}, detailed{}
	}
	switch o.Kind {
	case policy.OriginGrant:
		src := source{Kind: "cr", Label: "Operator CR", Ref: "TailnetGrant " + o.Name}
		for _, g := range objs.grants {
			if g.Name == o.Name {
				if g.Labels[managedByLabel] == managedBy {
					src.Kind, src.Label = "console", "Console"
				}
				return src, expiryOf(g.Spec.ExpiresAt, now)
			}
		}
		return src, detailed{}
	case policy.OriginIngress, policy.OriginEgress:
		return source{Kind: "cr", Label: "Operator CR", Detail: "application " + o.Namespace, Ref: o.Kind + " " + o.Namespace + "/" + o.Name}, detailed{}
	case policy.OriginSpoke:
		return source{Kind: "spoke", Label: "Spoke", Name: o.Name}, detailed{}
	}
	return source{Kind: "unknown", Label: "unknown"}, detailed{}
}

// Group by policy destination within one tailnet, not by namespace or displayed hostname.
// A masked user reference may stand for different people; never combine their permissions.
func simpleRows(personal, everyone []accessRow, searching bool) (mine, shared []simpleRow) {
	var rows []simpleRow
	index := map[target]int{}
	add := func(rules []accessRow, allowNew bool) {
		for _, r := range rules {
			for _, t := range r.Targets {
				i, ok := index[t]
				if !ok {
					if !allowNew {
						continue
					}
					i = len(rows)
					rows = append(rows, simpleRow{Target: t})
					if !t.Masked {
						index[t] = i
					}
				}
				row := &rows[i]
				row.Rules = append(row.Rules, r)
				row.Ports = append(row.Ports, r.Ports...)
			}
		}
	}
	add(personal, true)
	n := len(rows)
	// Include everyone rules for a visible destination; show everyone-only destinations
	// in Simple only while searching. Neither case duplicates a personal destination.
	add(everyone, searching)
	for i := range rows {
		slices.SortFunc(rows[i].Ports, portOrder)
		rows[i].Ports = slices.Compact(rows[i].Ports)
	}
	byName := func(a, b simpleRow) int {
		return cmp.Or(strings.Compare(a.Target.Title, b.Target.Title), strings.Compare(a.Target.Context, b.Target.Context), strings.Compare(a.Target.Value, b.Target.Value))
	}
	mine, shared = rows[:n], rows[n:]
	slices.SortStableFunc(mine, byName)
	slices.SortStableFunc(shared, byName)
	return mine, shared
}

// describe never shows another person's reference: a user destination is masked.
// A host alias shows the value it stands for; it, an address, a prefix and "*" also carry the
// network an address search compares against.
func describe(d string, isMe func(string) bool, objs tailnetObjects, hosts map[string]string, other bool) target {
	if strings.Contains(d, "@") {
		if isMe(d) {
			mine := "your devices"
			if other {
				mine = "this person's devices"
			}
			return target{Value: mine, Masked: true, Title: mine}
		}
		return target{Value: "a user's devices", Masked: true, Title: "a user's devices"}
	}
	t := target{Value: d, Title: d}
	switch v, alias := hosts[d]; {
	case d == "*":
		t.Any = true
	case alias:
		t.Name, t.Address, t.Net = v, v, networkOf(v)
	default:
		t.Net = networkOf(d)
	}
	for _, in := range objs.ingresses {
		if in.Status.Tag == d {
			t.Name = "ingress " + in.Namespace + "/" + in.Name
			t.Context = in.Namespace + "/" + in.Name
			if len(in.Status.Hosts) > 0 {
				t.Name += " (" + strings.Join(in.Status.Hosts, ", ") + ")"
				t.Title, t.Address = in.Status.Hosts[0], strings.Join(in.Status.Hosts[1:], "\n")
			}
			return t
		}
	}
	for _, s := range objs.sites {
		for _, p := range s.Spec.Prefixes {
			if string(p) == d {
				t.Name = "site " + s.Name
				t.Context = t.Name
				return t
			}
		}
	}
	return t
}

func tcpPorts(ports []int32) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, fmt.Sprintf("tcp:%d", p))
	}
	return out
}

// portOrder sorts the port strings of rules ("tcp:443", "80", "tcp:8000-8080", "*") by port
// number, a range by its first port and a string without a number first. Text decides a tie.
func portOrder(a, b string) int {
	number := func(s string) int {
		if i := strings.LastIndexByte(s, ':'); i >= 0 {
			s = s[i+1:]
		}
		s, _, _ = strings.Cut(s, "-")
		n, err := strconv.Atoi(s)
		if err != nil {
			return -1
		}
		return n
	}
	return cmp.Or(cmp.Compare(number(a), number(b)), strings.Compare(a, b))
}

func sameSet(a, b []string) bool { return subset(a, b) && subset(b, a) }

func subset(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

func remaining(d time.Duration) string {
	switch {
	case d <= 0:
		return "expired"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh %02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
	return fmt.Sprintf("%dm", int((d+time.Minute-1)/time.Minute))
}

// loadAccess evaluates every tailnet for one person, named by provider identifier; other tells
// evaluate it is somebody else. The second result is how the first tailnet that knows the person
// names them, empty when none does.
func (s *Server) loadAccess(ctx context.Context, person string, other bool) ([]accessSection, string, error) {
	var tns tnv1.TailnetList
	var ins tnv1.TailnetIngressList
	var sites tnv1.TailnetSiteList
	var grants tnv1.TailnetGrantList
	if err := s.reader.List(ctx, &tns); err != nil {
		return nil, "", err
	}
	if err := s.reader.List(ctx, &ins); err != nil {
		return nil, "", err
	}
	if err := s.reader.List(ctx, &sites); err != nil {
		return nil, "", err
	}
	if err := s.reader.List(ctx, &grants); err != nil {
		return nil, "", err
	}
	// The cache lists in no fixed order; a tie between two CRs must not change between requests.
	slices.SortFunc(tns.Items, func(a, b tnv1.Tailnet) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(grants.Items, func(a, b tnv1.TailnetGrant) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(ins.Items, func(a, b tnv1.TailnetIngress) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	var out []accessSection
	label := ""
	for _, tn := range tns.Items {
		var objs tailnetObjects
		for _, in := range ins.Items {
			if in.Spec.TailnetRef.Name == tn.Name {
				objs.ingresses = append(objs.ingresses, in)
			}
		}
		for _, st := range sites.Items {
			if st.Spec.TailnetRef.Name == tn.Name {
				objs.sites = append(objs.sites, st)
			}
		}
		for _, g := range grants.Items {
			if g.Spec.TailnetRef.Name == tn.Name {
				objs.grants = append(objs.grants, g)
			}
		}
		sec := accessSection{Tailnet: tn.Name}
		data, err := s.dir.get(ctx, tn.Name)
		if err == nil {
			if label == "" {
				for _, u := range data.Users {
					if u.ProviderID != "" && u.ProviderID == person {
						label = personLabel(u)
						break
					}
				}
			}
			err = evaluate(&sec, data, person, other, objs, time.Now())
		}
		if err != nil {
			s.log.Info("access read failed", "tailnet", tn.Name, "error", err.Error())
			sec = accessSection{Tailnet: tn.Name, Problem: true}
		}
		out = append(out, sec)
	}
	return out, label, nil
}

// personLabel names a Headscale user for a list a human reads.
func personLabel(u headscale.User) string {
	label := or(u.DisplayName, u.Name)
	if u.Email != "" {
		label += " · " + u.Email
	}
	return label
}

// viewedPerson is the person an admin looks at: Label names them, ID is the provider identifier
// the links carry, and Unknown says no tailnet has a user for it. All empty in the own view.
type viewedPerson struct {
	Label, ID string
	Unknown   bool
}

type accessView struct {
	Advanced bool
	Query    string
	Sections []accessSection
	Matched  bool
	Person   viewedPerson
	Admin    bool
	// The three links of the page, built once so every parameter keeps its place.
	SimpleLink, AdvancedLink, ClearLink string
}

// accessLink writes a link to the access page with the parameters in a fixed order. A space
// becomes "%20", as html/template would write it, not the "+" of url.Values.
func accessLink(advanced bool, query, person string) string {
	link, sep := "/access", "?"
	add := func(key, value string) {
		if value == "" {
			return
		}
		link += sep + key + "=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
		sep = "&"
	}
	if advanced {
		add("view", "advanced")
	}
	add("q", query)
	add("person", person)
	return link
}

// Search the evaluated, masked destinations, never the source policy or user directory.
// All words must match the same destination, even when a rule grants several targets.
// A word that is an IP address also matches a destination whose network contains it, so an
// address behind a host alias or inside a prefix is found.
func searchDestinations(tailnet, audience string, rows []accessRow, words []string) []accessRow {
	if len(words) == 0 {
		return rows
	}
	var found []accessRow
	for _, row := range rows {
		common := strings.Join([]string{tailnet, audience, strings.Join(row.Ports, " ")}, " ")
		var targets []target
		for _, t := range row.Targets {
			text := strings.ToLower(strings.Join([]string{common, t.Title, t.Address, t.Name, t.Value}, " "))
			matches := func(word string) bool {
				if strings.Contains(text, word) {
					return true
				}
				addr, err := netip.ParseAddr(word)
				return err == nil && (t.Any || (t.Net.IsValid() && t.Net.Contains(addr)))
			}
			if !slices.ContainsFunc(words, func(word string) bool { return !matches(word) }) {
				targets = append(targets, t)
			}
		}
		if len(targets) > 0 {
			row.Targets = targets
			found = append(found, row)
		}
	}
	return found
}

func accessResults(sections []accessSection, query string, advanced bool) accessView {
	v := accessView{Advanced: advanced, Query: strings.TrimSpace(query)}
	words := strings.Fields(strings.ToLower(v.Query))
	for _, sec := range sections {
		sec.Personal = searchDestinations(sec.Tailnet, "personal", sec.Personal, words)
		sec.Everyone = searchDestinations(sec.Tailnet, "for everyone", sec.Everyone, words)
		if !advanced {
			sec.Simple, sec.Shared = simpleRows(sec.Personal, sec.Everyone, len(words) > 0)
		}
		match := len(sec.Personal) > 0 || ((advanced || len(words) > 0) && len(sec.Everyone) > 0)
		v.Matched = v.Matched || match
		// An unreadable policy is not proof of no access. Keep its warning in either view.
		if match || sec.Problem || (advanced && len(words) == 0) {
			v.Sections = append(v.Sections, sec)
		}
	}
	return v
}

func (s *Server) accessPage(w http.ResponseWriter, r *http.Request, sess *session) {
	params := r.URL.Query()
	person := strings.TrimSpace(params.Get("person"))
	admin := sess.Role == roleAdmin
	if person != "" && !admin {
		s.message(w, r, http.StatusForbidden, "Admins only", adminsOnly)
		return
	}
	secs, label, err := s.loadAccess(r.Context(), or(person, identityOf(sess)), person != "")
	if err != nil {
		s.log.Info("access read failed")
		s.message(w, r, http.StatusServiceUnavailable, "Access unavailable", "The console cannot read the cluster state right now.")
		return
	}
	body := accessResults(secs, params.Get("q"), params.Get("view") == "advanced")
	body.Admin = admin
	title := "My access"
	if person != "" {
		// Without a user anywhere the identifier is all there is to name; the admin chose it.
		body.Person = viewedPerson{Label: or(label, person), ID: person, Unknown: label == ""}
		title = "Access of " + body.Person.Label
	}
	body.SimpleLink = accessLink(false, body.Query, person)
	body.AdvancedLink = accessLink(true, body.Query, person)
	body.ClearLink = accessLink(body.Advanced, "", person)
	s.render(w, http.StatusOK, "access", page{Title: title, Session: sess, Body: body})
}

type peopleView struct {
	Filter  string
	People  []personLink
	Problem []string
}

// personLink is one entry of the people list, with the finished link to that person's access.
type personLink struct{ Label, Link string }

// peoplePage lists everybody an admin can look at: every Headscale user with a provider
// identifier, over all tailnets, each identifier once.
func (s *Server) peoplePage(w http.ResponseWriter, r *http.Request, sess *session) {
	var tns tnv1.TailnetList
	if err := s.reader.List(r.Context(), &tns); err != nil {
		s.log.Info("people read failed")
		s.message(w, r, http.StatusServiceUnavailable, "People unavailable", "The console cannot read the cluster state right now.")
		return
	}
	slices.SortFunc(tns.Items, func(a, b tnv1.Tailnet) int { return strings.Compare(a.Name, b.Name) })
	body := peopleView{Filter: r.URL.Query().Get("people")}
	seen := map[string]bool{}
	for _, tn := range tns.Items {
		data, err := s.dir.get(r.Context(), tn.Name)
		if err != nil {
			s.log.Info("people read failed", "tailnet", tn.Name, "error", err.Error())
			body.Problem = append(body.Problem, tn.Name)
			continue
		}
		for _, u := range data.Users {
			if u.ProviderID == "" || seen[u.ProviderID] {
				continue
			}
			seen[u.ProviderID] = true
			body.People = append(body.People, personLink{Label: personLabel(u), Link: accessLink(false, "", u.ProviderID)})
		}
	}
	slices.SortFunc(body.People, func(a, b personLink) int { return strings.Compare(a.Label, b.Label) })
	s.render(w, http.StatusOK, "access_people", page{Title: "People", Session: sess, Body: body})
}
