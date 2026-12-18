package console

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// managedBy marks the grants the console created; it changes no other grant.
const (
	managedByLabel = "app.kubernetes.io/managed-by"
	managedBy      = "tailnet-console"
	maxListItems   = 16  // sources and ports, as the CRD allows
	maxPrefixes    = 512 // target prefixes, as the CRD allows
	// everyone is the one recipient that is not a person or a group: every person signed in to
	// the tailnet. A Tailnet must permit it in policy.grantSourceAllowlist.
	everyone = "autogroup:member"
)

// grantDurations are the only lifetimes the console offers; 0 is permanent.
var grantDurations = []struct {
	Value, Label string
	D            time.Duration
}{
	{"30m", "30 minutes", 30 * time.Minute}, {"1h", "1 hour", time.Hour}, {"4h", "4 hours", 4 * time.Hour},
	{"8h", "8 hours", 8 * time.Hour}, {"24h", "24 hours", 24 * time.Hour}, {"7d", "7 days", 7 * 24 * time.Hour},
	{"30d", "30 days", 30 * 24 * time.Hour}, {"365d", "1 year", 365 * 24 * time.Hour}, {"permanent", "Permanent", 0},
}

// durationsFor is what a role may ask for: an admin every lifetime, anybody else every one but
// "Permanent". An admin who asks for themselves may choose it, because they could write the grant
// without asking at all.
func durationsFor(admin bool) any {
	if admin {
		return grantDurations
	}
	return grantDurations[:len(grantDurations)-1]
}

// grantTarget is one destination a grant may name: an ingress, a spoke tag or addresses inside a
// site. Key is the form value. Kind, Name and Address are the columns of the target table.
type grantTarget struct {
	Key, Tailnet, Label string
	Kind, Name          string
	Address             []string         // an ingress's hosts, else the tag or the site's prefixes
	Tag                 string           // ingress or spoke tag; empty for a site
	Site                []string         // the site's prefixes, within which the grant's prefixes must lie
	Ports               []int32          // the target's current ports, each once and ascending
	Exposes             map[int32]string // an ingress's expose names by port
}

// Simple tells whether a request for the target needs nothing typed: a tag with known ports,
// which the form lists to tick. A site needs addresses, and a target without known ports needs
// ports; the advanced request offers those.
func (t grantTarget) Simple() bool { return t.Tag != "" && len(t.Ports) > 0 }

// PortText lists the target's ports for a table cell and a sentence.
func (t grantTarget) PortText() string {
	var out []string
	for _, p := range t.Ports {
		out = append(out, strconv.Itoa(int(p)))
	}
	return strings.Join(out, ", ")
}

// grantRecipient is one source a grant may name. Kind is "everyone", "group" or "person".
type grantRecipient struct{ Value, Label, Kind string }

// grantTailnet is what a grant on one policy-owning Tailnet may name.
type grantTailnet struct {
	Name        string
	Targets     []grantTarget
	Recipients  []grantRecipient
	Problem     bool // the console API gave no users or policy: no recipients, no spoke tags
	EveryoneOff bool // the Tailnet's policy.grantSourceAllowlist does not permit a grant for everyone
}

// Of lists the recipients of one kind, for the blocks of the form.
func (gt grantTailnet) Of(kind string) []grantRecipient {
	var out []grantRecipient
	for _, r := range gt.Recipients {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// grantOptions lists every Tailnet that owns its policy with its targets and recipients. The form
// and the check of a submitted form use the same list, so the server accepts only what it offers.
func (s *Server) grantOptions(ctx context.Context) ([]grantTailnet, error) {
	var tns tnv1.TailnetList
	var ins tnv1.TailnetIngressList
	var sites tnv1.TailnetSiteList
	if err := s.reader.List(ctx, &tns); err != nil {
		return nil, err
	}
	if err := s.reader.List(ctx, &ins); err != nil {
		return nil, err
	}
	if err := s.reader.List(ctx, &sites); err != nil {
		return nil, err
	}
	var out []grantTailnet
	for i := range tns.Items {
		tn := &tns.Items[i]
		if m := policyMode(tn); m != "DryRun" && m != "Apply" {
			continue
		}
		data, err := s.dir.get(ctx, tn.Name)
		groups, _, rules, perr := parseLive(data.Policy)
		gt := grantTailnet{Name: tn.Name, Problem: err != nil || perr != nil}
		if gt.Problem {
			data, groups, rules = tailnetData{}, nil, nil
		}
		hubTags := map[string]bool{}
		for _, in := range ins.Items {
			if in.Spec.TailnetRef.Name != tn.Name || in.Status.Tag == "" {
				continue
			}
			hubTags[in.Status.Tag] = true
			var ports []int32
			names := map[int32]string{}
			for _, e := range in.Spec.Exposes {
				ports = append(ports, e.Port)
				if names[e.Port] != "" {
					names[e.Port] += ", "
				}
				names[e.Port] += e.Name
			}
			address := in.Status.Hosts
			if len(address) == 0 {
				address = []string{in.Status.Tag}
			}
			gt.Targets = append(gt.Targets, grantTarget{Key: tn.Name + "/ingress/" + in.Namespace + "/" + in.Name, Tailnet: tn.Name,
				Label: "ingress " + in.Namespace + "/" + in.Name + " (" + in.Status.Tag + ")", Tag: in.Status.Tag, Ports: ports, Exposes: names,
				Kind: "Ingress", Name: in.Namespace + "/" + in.Name, Address: address})
		}
		for _, st := range spokeTags(tn, hubTags, data, rules) {
			gt.Targets = append(gt.Targets, grantTarget{Key: tn.Name + "/spoke/" + st.tag, Tailnet: tn.Name,
				Label: "spoke " + st.spoke + " " + st.tag, Tag: st.tag, Ports: tcpPortNumbers(st.ports),
				Kind: "Spoke", Name: st.spoke, Address: []string{st.tag}})
		}
		for _, st := range sites.Items {
			if st.Spec.TailnetRef.Name != tn.Name || len(st.Spec.Prefixes) == 0 {
				continue
			}
			var ps []string
			for _, p := range st.Spec.Prefixes {
				ps = append(ps, string(p))
			}
			shown := strings.Join(ps, ", ")
			if len(ps) > 3 { // the form lists every prefix under its field
				shown = strings.Join(ps[:3], ", ") + " and " + strconv.Itoa(len(ps)-3) + " more"
			}
			// The target table names every prefix, so the filter finds the site by any of them.
			gt.Targets = append(gt.Targets, grantTarget{Key: tn.Name + "/site/" + st.Name, Tailnet: tn.Name,
				Label: "site " + st.Name + " (" + shown + ")", Site: ps, Kind: "Site", Name: st.Name, Address: ps})
		}
		slices.SortFunc(gt.Targets, func(a, b grantTarget) int { return strings.Compare(a.Key, b.Key) })
		// Every port once and ascending, whatever the source: two HTTP exposes share 443, and the
		// rules of a spoke tag write a port with and without "tcp:".
		for i := range gt.Targets {
			slices.Sort(gt.Targets[i].Ports)
			gt.Targets[i].Ports = slices.Compact(gt.Targets[i].Ports)
		}
		for _, u := range data.Users {
			// The CRD takes a reference with exactly one "@" and no space, of at most 512 bytes.
			if u.ProviderID == "" || strings.ContainsAny(u.ProviderID, "@ \t\r\n") || len(u.ProviderID) >= 512 {
				continue
			}
			gt.Recipients = append(gt.Recipients, grantRecipient{Value: u.ProviderID + "@", Label: personLabel(u), Kind: "person"})
		}
		slices.SortFunc(gt.Recipients, func(a, b grantRecipient) int { return strings.Compare(a.Label, b.Label) })
		var names []string
		for g := range groups {
			names = append(names, g)
		}
		slices.Sort(names)
		for _, g := range names {
			gt.Recipients = append(gt.Recipients, grantRecipient{Value: g, Label: g, Kind: "group"})
		}
		// Everyone comes first, and only where the Tailnet permits it. Without the directory the
		// form offers no recipient at all.
		gt.EveryoneOff = !slices.Contains(tn.Spec.Policy.GrantSourceAllowlist, everyone)
		if !gt.EveryoneOff && !gt.Problem {
			gt.Recipients = slices.Insert(gt.Recipients, 0, grantRecipient{Value: everyone, Label: "Everyone signed in to the tailnet", Kind: "everyone"})
		}
		out = append(out, gt)
	}
	slices.SortFunc(out, func(a, b grantTailnet) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// tcpPortNumbers keeps the single TCP ports of rule port strings ("tcp:5432", "5432").
func tcpPortNumbers(ports []string) []int32 {
	var out []int32
	for _, p := range ports {
		if n, err := strconv.ParseUint(strings.TrimPrefix(p, "tcp:"), 10, 16); err == nil && n > 0 {
			out = append(out, int32(n))
		}
	}
	return out
}

func findTarget(opts []grantTailnet, key string) (*grantTailnet, *grantTarget) {
	for i := range opts {
		for j := range opts[i].Targets {
			if opts[i].Targets[j].Key == key {
				return &opts[i], &opts[i].Targets[j]
			}
		}
	}
	return nil, nil
}

// grantForm is a submitted or prefilled form; the page shows it again with its errors. Ports is
// every port the form sent: Picked, the ticked or hidden ones, and More, the text field.
type grantForm struct {
	Target      string
	Ports       string
	Picked      []string
	More        string
	Prefixes    string
	Sources     []string
	Duration    string
	Description string
	Mode        string // "advanced" for the full request form
}

func durationOf(v string) (time.Duration, bool) {
	for _, d := range grantDurations {
		if d.Value == v {
			return d.D, true
		}
	}
	return 0, false
}

// buildGrantSpec checks every field of a form against the options and returns the spec it may
// write.
func buildGrantSpec(f grantForm, opts []grantTailnet, now time.Time) (tnv1.TailnetGrantSpec, []string) {
	var spec tnv1.TailnetGrantSpec
	var errs []string
	gt, target := findTarget(opts, f.Target)
	if target == nil {
		return spec, []string{"Choose a target from the list."}
	}
	spec.TailnetRef = tnv1.TailnetRef{Name: gt.Name}
	if target.Tag != "" {
		spec.Target.Tag = target.Tag
	} else {
		ps, err := parsePrefixes(f.Prefixes, target.Site)
		if err != "" {
			errs = append(errs, err)
		}
		spec.Target.Prefixes = ps
	}
	ports, err := parsePorts(f.Ports)
	if err != "" {
		errs = append(errs, err)
	}
	spec.Ports = ports
	allowed := map[string]bool{}
	for _, r := range gt.Recipients {
		allowed[r.Value] = true
	}
	for _, src := range f.Sources {
		if !allowed[src] {
			errs = append(errs, "Choose recipients from the list.")
			break
		}
		if !slices.Contains(spec.Sources, src) {
			spec.Sources = append(spec.Sources, src)
		}
	}
	slices.Sort(spec.Sources)
	if len(spec.Sources) == 0 || len(spec.Sources) > maxListItems {
		errs = append(errs, fmt.Sprintf("Choose 1 to %d recipients.", maxListItems))
	}
	if len(spec.Sources) > 1 && slices.Contains(spec.Sources, everyone) {
		errs = append(errs, "Everyone signed in to the tailnet includes every other recipient: choose it alone.")
	}
	d, ok := durationOf(f.Duration)
	switch {
	case !ok:
		errs = append(errs, "Choose a duration from the list.")
	case d > 0:
		spec.ExpiresAt = &metav1.Time{Time: now.Add(d).UTC().Truncate(time.Second)}
	}
	spec.Description = strings.TrimSpace(f.Description)
	if utf8.RuneCountInString(spec.Description) > 253 || strings.ContainsFunc(spec.Description, func(r rune) bool { return r < 0x20 }) {
		errs = append(errs, "Keep the description to one line of at most 253 characters.")
	}
	return spec, errs
}

func parsePorts(v string) ([]int32, string) {
	var out []int32
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
		n, err := strconv.ParseUint(f, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Sprintf("%q is not a TCP port (1 to 65535).", f)
		}
		if !slices.Contains(out, int32(n)) {
			out = append(out, int32(n))
		}
	}
	slices.Sort(out)
	if len(out) == 0 || len(out) > maxListItems {
		return nil, fmt.Sprintf("Give 1 to %d TCP ports.", maxListItems)
	}
	return out, ""
}

// parsePrefixes accepts addresses (one host) and masked prefixes inside the site.
func parsePrefixes(v string, site []string) ([]tnv1.GatewayPrefix, string) {
	var scope []netip.Prefix
	for _, s := range site {
		if p, err := netip.ParsePrefix(s); err == nil {
			scope = append(scope, p)
		}
	}
	var out []tnv1.GatewayPrefix
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		p, err := netip.ParsePrefix(f)
		if !strings.Contains(f, "/") {
			var a netip.Addr
			if a, err = netip.ParseAddr(f); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return nil, fmt.Sprintf("%q is not an address or a masked prefix.", f)
		}
		if !slices.ContainsFunc(scope, func(s netip.Prefix) bool { return s.Bits() <= p.Bits() && s.Contains(p.Addr()) }) {
			return nil, fmt.Sprintf("%s is outside the site.", p)
		}
		if gp := tnv1.GatewayPrefix(p.String()); !slices.Contains(out, gp) {
			out = append(out, gp)
		}
	}
	slices.Sort(out)
	if len(out) == 0 || len(out) > maxPrefixes {
		return nil, fmt.Sprintf("Give 1 to %d addresses or prefixes inside the site.", maxPrefixes)
	}
	return out, ""
}

const nameAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// nameSuffix names grants and requests: the console chooses names, because the audit entry
// names the object before it exists.
func nameSuffix() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = nameAlphabet[int(b[i])%len(nameAlphabet)]
	}
	return string(b)
}

func actorOf(sess *session) *auditActor {
	return &auditActor{Issuer: sess.Issuer, Subject: sess.Subject, Name: sess.Name}
}

func expiresText(t *metav1.Time) string {
	if t == nil {
		return "permanent"
	}
	return t.UTC().Format(time.RFC3339)
}

// statusCode is the status the API server, or the operator's console API, answered with.
func statusCode(err error) int32 {
	if st, ok := err.(apierrors.APIStatus); ok || errors.As(err, &st) {
		return st.Status().Code
	}
	return int32(apiStatus(err))
}

// commit records the change, then makes it; a failed change is followed by grant.failed. written
// is false when the audit log refused the entry and nothing was changed. Call with s.changes
// held, so no observation runs between the entry and the change.
func (s *Server) commit(ctx context.Context, e auditEntry, apply func() error) (written bool, err error) {
	if err := s.audit.append(ctx, e); err != nil {
		s.log.Error(err, "audit write failed; change refused", "action", e.Action)
		return false, err
	}
	if err := apply(); err != nil {
		code := statusCode(err)
		s.log.Info("write failed", "action", e.Action, "status", code)
		failed := auditEntry{Action: actionFailed, Actor: e.Actor, Grant: e.Grant, Tailnet: e.Tailnet,
			Details: map[string]any{"action": e.Action, "status": code}}
		// Carry the spoke or the gateway and its cluster the attempt names, so the failure shares
		// its lifecycle row group.
		for _, k := range []string{"spoke", "gateway", "cluster"} {
			if v, ok := e.Details[k]; ok {
				failed.Details[k] = v
			}
		}
		if aerr := s.audit.append(ctx, failed); aerr != nil {
			s.log.Error(aerr, "audit write failed", "action", actionFailed)
		}
		return true, err
	}
	return true, nil
}

// change commits a change asked for in the console. It answers the request itself when something
// fails and reports whether the change was made.
func (s *Server) change(w http.ResponseWriter, r *http.Request, e auditEntry, apply func() error) bool {
	s.changes.Lock()
	written, err := s.commit(r.Context(), e, apply)
	s.changes.Unlock()
	if !written {
		s.message(w, r, http.StatusServiceUnavailable, "Change refused",
			"The console cannot write its audit log, so it makes no change. Check the audit volume and the anchor ConfigMap.")
		return false
	}
	if err == nil {
		return true
	}
	code := statusCode(err)
	if apierrors.IsConflict(err) || apiStatus(err) == http.StatusConflict {
		s.message(w, r, http.StatusConflict, "Changed meanwhile",
			"Somebody changed it at the same time. Reload the page and try again. The audit log records the attempt.")
		return false
	}
	s.message(w, r, http.StatusBadGateway, "Change failed",
		fmt.Sprintf("The API server did not accept the change (status %d). The audit log records the attempt.", code))
	return false
}

// detailed is a value with a second, muted line under it: the time a grant has left above the
// instant, a person's name above the reference.
type detailed struct{ Text, Detail string }

func expiryOf(at *metav1.Time, now time.Time) detailed {
	if at == nil {
		return detailed{}
	}
	return detailed{remaining(at.Sub(now)), at.UTC().Format("2006-01-02 15:04 UTC")}
}

// recipientOf names a person from names, the persons by provider identifier, and everyone in
// words; a group or an unknown reference stands as it is.
func recipientOf(src string, names map[string]string) detailed {
	if src == everyone {
		return detailed{"Everyone signed in", src}
	}
	if n := names[strings.TrimSuffix(src, "@")]; n != "" {
		return detailed{n, src}
	}
	return detailed{Text: src}
}

// grantRow is one line of the grant list. Recipients carry names: only admins see the list.
type grantRow struct {
	Name, Tailnet, Description string
	Target                     []string
	Ports                      []string
	Recipients                 []detailed
	Expires                    detailed
	Expired                    bool
	Revoked                    bool // revoked in the console: not extended again
	Ready                      state
	Managed                    bool
	ends                       time.Time // zero without an expiry
}

// text is what the search of a list reads.
func (g grantRow) text() []string {
	out := slices.Concat([]string{g.Name, g.Tailnet, g.Description}, g.Target, g.Ports)
	for _, r := range g.Recipients {
		out = append(out, r.Text, r.Detail)
	}
	return out
}

// sortGrants puts the grants in effect first: the next to expire at the top, those without an
// expiry last. The ended grants follow, the latest end first.
func sortGrants(rows []grantRow) {
	slices.SortFunc(rows, func(a, b grantRow) int {
		c := 0
		switch {
		case a.Expired != b.Expired:
			if a.Expired {
				return 1
			}
			return -1
		case a.Expired:
			c = b.ends.Compare(a.ends)
		case a.ends.IsZero() != b.ends.IsZero():
			if a.ends.IsZero() {
				return 1
			}
			return -1
		default:
			c = a.ends.Compare(b.ends)
		}
		if c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// grantsBody is the page "Grants". Keep is the query its forms carry; see kept.
type grantsBody struct {
	Grants      []grantRow
	GrantWindow window
	Search      listSearch
	Reload      string
	Keep        string
	Durations   any
	FourEyes    bool
}

// grantRowOf names recipients from names, the persons by provider identifier.
func grantRowOf(g *tnv1.TailnetGrant, names map[string]string, now time.Time) grantRow {
	row := grantRow{Name: g.Name, Tailnet: g.Spec.TailnetRef.Name, Description: g.Spec.Description, Ports: tcpPorts(g.Spec.Ports),
		Ready: condState(g.Status.Conditions, "Ready"), Managed: g.Labels[managedByLabel] == managedBy, Revoked: revoked(g),
		// "never" answers "Expires"; the duration and the audit log say "permanent".
		Expires: detailed{Text: "never"}}
	if g.Spec.Target.Tag != "" {
		row.Target = []string{g.Spec.Target.Tag}
	}
	for _, p := range g.Spec.Target.Prefixes {
		row.Target = append(row.Target, string(p))
	}
	for _, src := range g.Spec.Sources {
		row.Recipients = append(row.Recipients, recipientOf(src, names))
	}
	if g.Spec.ExpiresAt != nil {
		row.Expired = !now.Before(g.Spec.ExpiresAt.Time)
		row.Expires, row.ends = expiryOf(g.Spec.ExpiresAt, now), g.Spec.ExpiresAt.Time
	}
	return row
}

func (s *Server) grantsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	var list tnv1.TailnetGrantList
	if err := s.writer.List(r.Context(), &list); err != nil {
		s.log.Info("grant list failed")
		s.message(w, r, http.StatusServiceUnavailable, "Grants unavailable", "The console cannot read the grants right now.")
		return
	}
	names := map[string]map[string]string{}
	now := s.now()
	q, words := searchOf(r)
	var rows []grantRow
	for i := range list.Items {
		g := &list.Items[i]
		if row := grantRowOf(g, s.people(r.Context(), names, g.Spec.TailnetRef.Name), now); found(words, row.text()...) {
			rows = append(rows, row)
		}
	}
	sortGrants(rows)
	n := rowsAsked(r, "n")
	link := func(n int) string { return pageURL("/grants", "q", q, "n", rowsParam(n)) }
	body := grantsBody{Durations: grantDurations, FourEyes: s.fourEyes, Reload: link(n), Keep: kept(r),
		Search: listSearch{Path: "/grants", Label: "Find grants", Query: q, Clear: "/grants"}}
	body.Grants, body.GrantWindow = cut(rows, n, func(n int) string { return link(n) + "#more-grants" })
	s.render(w, http.StatusOK, "grants", page{Title: "Grants", Session: sess, Body: body})
}

// portChoice is one known port of the target in the form's list.
type portChoice struct {
	Value, Names string
	Checked      bool
}

// grantNewBody serves the grant form at Path ("/grants") and the request form ("/requests"),
// whose only recipient is the signed-in person (Self). Simple is the request form that lists the
// simple targets; the advanced one lists the others. People is the filter over the people of
// the grant form as the page starts with it.
type grantNewBody struct {
	Path      string
	Self      bool
	Simple    bool
	FourEyes  bool
	Admin     bool
	Tailnets  []grantTailnet
	Tailnet   *grantTailnet
	Target    *grantTarget
	Ports     []portChoice
	People    string
	Query     string // initial request target filter, never a selected target
	Form      grantForm
	Errors    []string
	Durations any
}

// Switch is the address of the request form in the other mode. No target stays chosen: a target
// stands in one mode only.
func (body grantNewBody) Switch() string {
	body.Simple = !body.Simple
	return body.Link("")
}

// Link is the address of the form in its mode, with target chosen.
func (body grantNewBody) Link(target string) string {
	q := url.Values{}
	if body.Self && !body.Simple {
		q.Set("mode", "advanced")
	}
	if target != "" {
		q.Set("target", target)
	} else if body.Query != "" {
		q.Set("q", body.Query)
	}
	if len(q) == 0 {
		return body.Path + "/new"
	}
	return body.Path + "/new?" + q.Encode()
}

func (s *Server) grantForm() grantNewBody {
	return grantNewBody{Path: "/grants", FourEyes: s.fourEyes, Admin: true, Durations: grantDurations}
}

// choose sets the target the form names and its port list: a port is ticked when the form
// carries it.
func (body *grantNewBody) choose() {
	body.Tailnet, body.Target = findTarget(body.Tailnets, body.Form.Target)
	if body.Target == nil {
		return
	}
	for _, p := range body.Target.Ports {
		v := strconv.Itoa(int(p))
		body.Ports = append(body.Ports, portChoice{Value: v, Names: body.Target.Exposes[p], Checked: slices.Contains(body.Form.Picked, v)})
	}
}

// A self request starts with no site prefixes and selects only a lone known port.
// A grant starts with the whole site and all known ports if they fit.
func (s *Server) prefill(body *grantNewBody, target string) {
	body.Form.Target, body.Form.Duration = target, "8h"
	if target == "" {
		return
	}
	_, tg := findTarget(body.Tailnets, target)
	if tg == nil {
		body.Errors = []string{"Choose a target from the list."}
		return
	}
	portLimit := maxListItems
	if body.Self {
		portLimit = 1
	} else {
		body.Form.Prefixes = strings.Join(tg.Site, ", ")
	}
	if len(tg.Ports) <= portLimit {
		for _, p := range tg.Ports {
			body.Form.Picked = append(body.Form.Picked, strconv.Itoa(int(p)))
		}
	}
	body.choose()
}

// peopleFilter is what the filter over the people starts with: the form's own value, cut to a
// length no name needs.
func peopleFilter(v string) string {
	if r := []rune(v); len(r) > 100 {
		return string(r[:100])
	}
	return v
}

func (s *Server) grantNewPage(w http.ResponseWriter, r *http.Request, sess *session) {
	opts, err := s.grantOptions(r.Context())
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Grants unavailable", "The console cannot read the cluster state right now.")
		return
	}
	body := s.grantForm()
	body.Tailnets = opts
	body.People = peopleFilter(r.URL.Query().Get("people"))
	s.prefill(&body, r.URL.Query().Get("target"))
	s.render(w, http.StatusOK, "grant_new", page{Title: "New grant", Session: sess, Body: body})
}

func (s *Server) readGrantForm(w http.ResponseWriter, r *http.Request) (grantForm, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if r.ParseForm() != nil {
		s.message(w, r, http.StatusBadRequest, "Invalid form", "The form could not be read.")
		return grantForm{}, false
	}
	f := grantForm{Target: r.PostForm.Get("target"), Picked: r.PostForm["ports"], More: r.PostForm.Get("more_ports"),
		Prefixes: r.PostForm.Get("prefixes"), Sources: r.PostForm["sources"], Duration: r.PostForm.Get("duration"),
		Description: r.PostForm.Get("description"), Mode: r.PostForm.Get("mode")}
	ports := slices.Clone(f.Picked)
	if f.More != "" {
		ports = append(ports, f.More)
	}
	f.Ports = strings.Join(ports, ", ")
	return f, true
}

// grantConfirmBody is the page that asks an admin to confirm a grant for everyone.
type grantConfirmBody struct {
	Form     grantForm
	Target   *grantTarget
	Grant    grantRow
	Duration string
	FourEyes bool
}

// grantCreate creates the grant, or with four-eyes approval asks another admin for it. A grant
// for everyone is written only after the admin confirmed it on a second page: without
// "confirm=yes" nothing is recorded and nothing is written.
func (s *Server) grantCreate(w http.ResponseWriter, r *http.Request, sess *session) {
	f, ok := s.readGrantForm(w, r)
	if !ok {
		return
	}
	opts, err := s.grantOptions(r.Context())
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Grants unavailable", "The console cannot read the cluster state right now.")
		return
	}
	spec, errs := buildGrantSpec(f, opts, s.now())
	if len(errs) > 0 {
		body := s.grantForm()
		body.Tailnets, body.Form, body.Errors, body.People = opts, f, errs, peopleFilter(r.PostForm.Get("people"))
		body.choose()
		s.render(w, http.StatusBadRequest, "grant_new", page{Title: "New grant", Session: sess, Body: body})
		return
	}
	if slices.Contains(spec.Sources, everyone) && r.PostForm.Get("confirm") != "yes" {
		_, target := findTarget(opts, f.Target)
		s.render(w, http.StatusOK, "grant_confirm", page{Title: "New grant", Session: sess, Body: grantConfirmBody{Form: f, Target: target,
			Grant: grantRowOf(&tnv1.TailnetGrant{Spec: spec}, nil, s.now()), Duration: durationLabel(f.Duration), FourEyes: s.fourEyes}})
		return
	}
	if s.fourEyes {
		s.submitRequest(w, r, sess, createRequest(spec, f.Duration, identityOf(sess), requestedAsAdmin))
		return
	}
	g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: "console-" + nameSuffix(), Labels: map[string]string{managedByLabel: managedBy}}, Spec: spec}
	e := auditEntry{Action: "grant.create", Actor: actorOf(sess), Grant: g.Name, Tailnet: spec.TailnetRef.Name, Details: grantDetails(spec)}
	if s.change(w, r, e, func() error { return s.writer.Create(r.Context(), g) }) {
		http.Redirect(w, r, "/grants", http.StatusSeeOther)
	}
}

// managedGrant loads a grant the console may change, one it created, or answers the request.
func (s *Server) managedGrant(w http.ResponseWriter, r *http.Request) *tnv1.TailnetGrant {
	var g tnv1.TailnetGrant
	if err := s.writer.Get(r.Context(), client.ObjectKey{Name: r.PathValue("name")}, &g); err != nil {
		if apierrors.IsNotFound(err) {
			s.message(w, r, http.StatusNotFound, "No such grant", "The grant does not exist.")
		} else {
			s.message(w, r, http.StatusServiceUnavailable, "Grants unavailable", "The console cannot read the grant right now.")
		}
		return nil
	}
	if g.Labels[managedByLabel] != managedBy {
		s.message(w, r, http.StatusForbidden, "Not a console grant",
			"The console did not create this grant and does not change it. Change it where it is defined, in Git or with kubectl.")
		return nil
	}
	return &g
}

// extensionOf is the patch of an extension against the grant as it was read. It carries the
// resource version: a revocation between the read and the write then fails the extension with
// a conflict, where a plain patch would set the later expiry over the revocation. A revocation
// carries none, so it always wins.
func extensionOf(read *tnv1.TailnetGrant) client.Patch {
	return client.MergeFromWithOptions(read, client.MergeFromWithOptimisticLock{})
}

// setExpiry extends (a duration from now) or revokes (expiresAt now) a console grant. With
// four-eyes approval an extension becomes a request; a revocation acts at once and marks the
// grant, which nobody extends after that. A user revokes only a console grant that names them
// alone.
func (s *Server) setExpiry(revoke bool) func(http.ResponseWriter, *http.Request, *session) {
	return func(w http.ResponseWriter, r *http.Request, sess *session) {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if r.ParseForm() != nil {
			s.message(w, r, http.StatusBadRequest, "Invalid form", "The form could not be read.")
			return
		}
		g := s.managedGrant(w, r)
		if g == nil {
			return
		}
		back := "/grants"
		if sess.Role != roleAdmin {
			if !revoke || !extendable(g, g.Spec.TailnetRef.Name, identityOf(sess), true) {
				s.message(w, r, http.StatusForbidden, "Not your grant", "You may revoke only a console grant that names you alone.")
				return
			}
			back = "/requests"
		}
		back += kept(r)
		now := s.now().UTC().Truncate(time.Second)
		if revoke && g.Spec.ExpiresAt != nil && !g.Spec.ExpiresAt.After(now) {
			// A later expiresAt would start the retention anew.
			s.message(w, r, http.StatusConflict, "Already expired", "The grant expired already; there is nothing to revoke.")
			return
		}
		next, action := &metav1.Time{Time: now}, "grant.revoke"
		orig := g.DeepCopy()
		patch := client.MergeFrom(orig)
		if revoke {
			metav1.SetMetaDataAnnotation(&g.ObjectMeta, revokedAnnotation, now.Format(time.RFC3339))
		} else {
			d, ok := durationOf(r.PostForm.Get("duration"))
			if !ok {
				s.message(w, r, http.StatusBadRequest, "Invalid duration", "Choose a duration from the list.")
				return
			}
			if s.refuseRevoked(w, r, g) {
				return
			}
			patch = extensionOf(orig)
			if s.fourEyes {
				s.submitRequest(w, r, sess, extendRequest(g, r.PostForm.Get("duration"), identityOf(sess), requestedAsAdmin))
				return
			}
			next, action = nil, "grant.extend"
			if d > 0 {
				next = &metav1.Time{Time: now.Add(d)}
			}
		}
		e := auditEntry{Action: action, Actor: actorOf(sess), Grant: g.Name, Tailnet: g.Spec.TailnetRef.Name,
			Details: map[string]any{"from": expiresText(g.Spec.ExpiresAt), "to": expiresText(next)}}
		g.Spec.ExpiresAt = next
		if s.change(w, r, e, func() error { return s.writer.Patch(r.Context(), g, patch) }) {
			http.Redirect(w, r, back, http.StatusSeeOther)
		}
	}
}

// auditRow is one entry as the audit page shows it.
type auditRow struct {
	Seq                 uint64
	Time, Action, Actor string
	Subject             string
	Origin              string // who acted when the entry names nobody
	Tailnet, Grant      string
	Spoke, Gateway      string // the fragment or gateway this entry belongs to: spokeKey, gatewayKey
	About, Link         string // the grant, spoke or gateway by name, and the audit log narrowed to it
	Details             []string
	Broken              bool
}

type auditBody struct {
	Rows    []auditRow
	Breaks  []string
	Problem bool
	Total   int
	Filter  string // what the page is narrowed to; empty for the whole log
	Older   string // the next page, with the same filter and search; empty when there is none
	All     string // the whole log, with the same search
	Search  listSearch
}

// text is what the search of the audit log reads.
func (a auditRow) text() []string {
	return append([]string{a.Action, a.About, a.Time, a.Actor, a.Subject, a.Origin, a.Tailnet}, a.Details...)
}

const auditPage = 200

// auditRowOf shows one entry. An entry without a person was written by the console itself, except
// the observations: they record a change somebody made elsewhere, with kubectl or in Git.
func auditRowOf(e auditEntry) auditRow {
	row := auditRow{Seq: e.Seq, Time: e.Time.UTC().Format("2006-01-02 15:04:05 UTC"), Action: e.Action,
		Tailnet: e.Tailnet, Grant: e.Grant, Broken: e.Action == actionBroken}
	// A grant, a spoke fragment and a gateway each form a lifecycle: the audit page filters by
	// it, and the row leads to that history.
	if e.Grant != "" {
		row.About, row.Link = e.Grant, auditLink("grant", e.Grant)
	}
	if sp, ok := e.Details["spoke"].(string); ok && sp != "" {
		row.Spoke, row.About = spokeKey(e.Tailnet, sp), sp
		row.Link = auditLink("spoke", row.Spoke)
	}
	if gw, ok := e.Details["gateway"].(string); ok && gw != "" {
		cluster, _ := e.Details["cluster"].(string)
		if cluster == hubCluster {
			cluster = ""
		}
		row.Gateway = gatewayKey(e.Tailnet, cluster, gw)
		row.About, row.Link = strings.TrimPrefix(row.Gateway, e.Tailnet+"/"), auditLink("gateway", row.Gateway)
	}
	switch {
	case e.Actor != nil:
		row.Actor, row.Subject = or(e.Actor.Name, e.Actor.Subject), e.Actor.Issuer+" "+e.Actor.Subject
	case e.Action == actionObserved, e.Action == actionSpokeObserved:
		row.Origin = "unknown"
	case e.Action == actionExpired:
		row.Origin = "operator"
	default:
		row.Origin = "console"
	}
	var keys []string
	for k := range e.Details {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		row.Details = append(row.Details, fmt.Sprintf("%s: %v", k, e.Details[k]))
	}
	return row
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, sess *session) {
	st := s.audit.state(r.Context())
	if st.Err != nil {
		s.log.Error(st.Err, "audit check failed")
	} else {
		s.breaks.Store(int64(len(st.Breaks)))
	}
	before := uint64(0)
	if v := r.URL.Query().Get("before"); v != "" {
		before, _ = strconv.ParseUint(v, 10, 64)
	}
	q, words := searchOf(r)
	body := auditBody{Breaks: st.Breaks, Problem: st.Err != nil, Total: len(st.Entries),
		All: pageURL("/audit", "q", q), Search: listSearch{Path: "/audit", Label: "Find entries", Query: q}}
	// The page narrows to one grant, spoke or gateway by the keys the rows carry. The chain is
	// checked over the whole log all the same.
	want := map[string]string{}
	for _, kind := range []string{"grant", "spoke", "gateway"} {
		if v := r.URL.Query().Get(kind); v != "" {
			want[kind] = v
			body.Filter = strings.TrimSpace(body.Filter + " " + kind + " " + v)
			body.Search.Keep = append(body.Search.Keep, [2]string{kind, v})
		}
	}
	narrowed := url.Values{}
	for kind, v := range want {
		narrowed.Set(kind, v)
	}
	if body.Search.Clear = "/audit"; len(narrowed) > 0 {
		body.Search.Clear += "?" + narrowed.Encode()
	}
	match := func(row auditRow) bool {
		return (want["grant"] == "" || row.Grant == want["grant"]) && (want["spoke"] == "" || row.Spoke == want["spoke"]) &&
			(want["gateway"] == "" || row.Gateway == want["gateway"])
	}
	for i := len(st.Entries) - 1; i >= 0; i-- {
		e := st.Entries[i]
		if before > 0 && e.Seq >= before {
			continue
		}
		if len(want) > 0 && !about(st.Entries, i, match) {
			continue
		}
		// The search reads every entry, so a hit on an older page is found from the first one.
		row := auditRowOf(e)
		if !found(words, row.text()...) {
			continue
		}
		if len(body.Rows) == auditPage {
			narrowed.Set("before", strconv.FormatUint(body.Rows[len(body.Rows)-1].Seq, 10))
			if q != "" {
				narrowed.Set("q", q)
			}
			body.Older = "/audit?" + strings.ReplaceAll(narrowed.Encode(), "+", "%20")
			break
		}
		body.Rows = append(body.Rows, row)
	}
	s.render(w, http.StatusOK, "audit", page{Title: "Audit log", Session: sess, Body: body})
}

// CheckAudit reads the whole audit log and records its breaks. Without access management it does
// nothing.
func (s *Server) CheckAudit(ctx context.Context) {
	if s.audit == nil {
		return
	}
	st := s.audit.verify(ctx)
	if st.Err != nil {
		s.log.Error(st.Err, "audit check failed; changes are refused until it succeeds")
		return
	}
	s.breaks.Store(int64(len(st.Breaks)))
}

// WatchAudit repeats CheckAudit every interval until ctx ends, so the break metric notices a
// changed file without a page view.
func (s *Server) WatchAudit(ctx context.Context, every time.Duration) {
	// This is the only check that reads the whole log; everything else reads what was appended
	// since the last one, so a line changed in place shows here, after at most one interval.
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.CheckAudit(ctx)
		}
	}
}
